// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PROVIDER: what this instance holds of its identity provider between requests, and the two cold paths that
//! fill it: the issuer's discovery document (`<issuer>/.well-known/openid-configuration`) and its key set (JWKS).
//!
//! Both are fetched in `open` and again in `refresh` (core schedules it on `F_NEXT_REFRESH_S`, and once after a
//! KEYS_STALE verify), through the FETCH Need: never from `verify`, which is pure compute over the keys held here.
//! Core owns the single-flight, the rate limit and the failure window of a refresh (IF §8.3); this module keeps no
//! timer, no backoff, no ticket and no rate floor.
//!
//! The discovery document's own `issuer` must equal the issuer it was requested from (RFC 8414 §3.3), so a
//! poisoned response cannot repoint `jwks_uri`. A failed refresh keeps serving the keys already held.

use std::borrow::Cow;
use std::sync::{Arc, OnceLock, PoisonError, RwLock};

use busbar_plugin_abi::fail::{failed, Fail};
use busbar_plugin_abi::host::level;
use sonic_rs::{JsonValueTrait, Value};

use crate::claims::{untrusted, Verifier};
use crate::config::Config;
use crate::http::{status_fail, Reports, JSON_HEADERS, MAX_BODY};
use crate::io::{Call, Io};
use crate::jwks::JwkSet;

/// The endpoints the issuer's discovery document names, as far as this plugin reads them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Discovered {
    /// The key-set URL.
    pub jwks_uri: Option<String>,
    /// Where the browser is sent to log in.
    pub authorization_endpoint: Option<String>,
    /// Where the authorization code is exchanged.
    pub token_endpoint: Option<String>,
}

/// Read a discovery document requested from `issuer`.
///
/// # Errors
/// Text naming why the document is not usable (never echoing it): not a JSON object, an `issuer` that is not the
/// issuer asked, an endpoint member that is not a URL string.
pub(crate) fn parse_discovery(body: &[u8], issuer: &str) -> Result<Discovered, String> {
    let value: Value = sonic_rs::from_slice(body)
        .map_err(|_| String::from("the discovery document is not a JSON document"))?;
    if !value.is_object() {
        return Err(String::from("the discovery document is not a JSON object"));
    }
    match value.get("issuer").and_then(|v| v.as_str()) {
        Some(named) if named == issuer => {}
        Some(named) => {
            return Err(format!(
                "the discovery document names issuer '{}', not the configured one",
                untrusted(named)
            ))
        }
        None => return Err(String::from("the discovery document names no issuer")),
    }
    let member = |name: &str| -> Result<Option<String>, String> {
        match value.get(name) {
            None => Ok(None),
            Some(v) => match v.as_str() {
                Some(url) => endpoint_url(name, url).map(|()| Some(url.to_owned())),
                None => Err(format!(
                    "the discovery document's {name} must be a URL string"
                )),
            },
        }
    };
    Ok(Discovered {
        jwks_uri: member("jwks_uri")?,
        authorization_endpoint: member("authorization_endpoint")?,
        token_endpoint: member("token_endpoint")?,
    })
}

/// A discovered endpoint's shape: an http(s) URL with no control characters (and, for the authorize endpoint, no
/// fragment). WHETHER it may be dialed in plaintext is the host's destination guard's, never this plugin's.
fn endpoint_url(name: &str, url: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url)
        .map_err(|_| format!("the discovery document's {name} is not a URL"))?;
    if url.chars().any(char::is_control)
        || (name == "authorization_endpoint" && parsed.fragment().is_some())
    {
        return Err(format!(
            "the discovery document's {name} carries control characters or a fragment"
        ));
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "the discovery document's {name} is not an http(s) URL"
        ));
    }
    Ok(())
}

/// What this instance holds of its provider: the key set and the discovered endpoints. Replaced whole by a
/// successful refresh; a read clones an `Arc`, so no lock is held across a verify.
pub(crate) struct Provider {
    cfg: Config,
    login_verifier: OnceLock<Verifier>,
    keys: RwLock<Option<Arc<JwkSet>>>,
    found: RwLock<Option<Arc<Discovered>>>,
    reports: Reports,
}

impl Provider {
    pub(crate) fn new(cfg: Config) -> Self {
        Provider {
            cfg,
            login_verifier: OnceLock::new(),
            keys: RwLock::new(None),
            found: RwLock::new(None),
            reports: Reports::default(),
        }
    }

    /// The settings this instance was opened with.
    pub(crate) fn config(&self) -> &Config {
        &self.cfg
    }

    /// The browser-login policy for these immutable settings, shared across completed logins.
    pub(crate) fn login_verifier(&self) -> &Verifier {
        self.login_verifier.get_or_init(|| {
            Verifier::for_id_token(
                &self.cfg.issuer,
                self.cfg.client_id(),
                self.cfg.role_claim(),
            )
        })
    }

    /// The key set held, `None` until one has been fetched.
    pub(crate) fn keys(&self) -> Option<Arc<JwkSet>> {
        self.keys
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Hold `set` as the key set (a refresh, or a test).
    pub(crate) fn hold_keys(&self, set: JwkSet) {
        *self.keys.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(set));
    }

    /// The discovered endpoints held, `None` until the document has been fetched.
    pub(crate) fn discovered(&self) -> Option<Arc<Discovered>> {
        self.found
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Fetch the discovery document and hold it.
    ///
    /// # Errors
    /// The request's `Fail`, or FAILED `F_PROTOCOL` for a document that is not usable. What was held stays.
    pub(crate) async fn discover<I: Io>(&self, io: &I) -> Result<Arc<Discovered>, Fail> {
        let url = self.cfg.discovery_url();
        let answer = self.get(io, &url, "discovery").await?;
        let found = parse_discovery(&answer.body, &self.cfg.issuer)
            .map_err(|why| Fail::failed_because(failed::F_PROTOCOL, why))?;
        let found = Arc::new(found);
        *self.found.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&found));
        Ok(found)
    }

    /// The discovered endpoints: held, else fetched.
    async fn endpoints<I: Io>(&self, io: &I) -> Result<Arc<Discovered>, Fail> {
        match self.discovered() {
            Some(found) => Ok(found),
            None => self.discover(io).await,
        }
    }

    /// The key-set URL: the configured `jwks_url`, else the discovery document's `jwks_uri`.
    ///
    /// # Errors
    /// The discovery `Fail`, or FAILED `F_PROTOCOL` when the document names none.
    pub(crate) async fn jwks_url<I: Io>(&self, io: &I) -> Result<Cow<'_, str>, Fail> {
        if let Some(url) = &self.cfg.jwks_url {
            return Ok(Cow::Borrowed(url));
        }
        self.endpoints(io)
            .await?
            .jwks_uri
            .clone()
            .map(Cow::Owned)
            .ok_or_else(|| {
                Fail::failed_because(
                    failed::F_PROTOCOL,
                    "the discovery document has no 'jwks_uri'; set jwks_url explicitly",
                )
            })
    }

    /// The IdP authorize endpoint: configured, else discovered; `None` when neither names one.
    ///
    /// # Errors
    /// The discovery `Fail`.
    pub(crate) async fn authorization_endpoint<I: Io>(
        &self,
        io: &I,
    ) -> Result<Option<Cow<'_, str>>, Fail> {
        if let Some(url) = &self.cfg.authorization_endpoint {
            return Ok(Some(Cow::Borrowed(url)));
        }
        Ok(self
            .endpoints(io)
            .await?
            .authorization_endpoint
            .clone()
            .map(Cow::Owned))
    }

    /// The IdP token endpoint: configured, else discovered; `None` when neither names one.
    ///
    /// # Errors
    /// The discovery `Fail`.
    pub(crate) async fn token_endpoint<I: Io>(&self, io: &I) -> Result<Option<Cow<'_, str>>, Fail> {
        if let Some(url) = &self.cfg.token_endpoint {
            return Ok(Some(Cow::Borrowed(url)));
        }
        Ok(self
            .endpoints(io)
            .await?
            .token_endpoint
            .clone()
            .map(Cow::Owned))
    }

    /// Fetch the key set and hold it. What was held stays on any failure.
    ///
    /// # Errors
    /// The request's `Fail`, or FAILED `F_PROTOCOL` for a document that is not a key set.
    pub(crate) async fn refresh_keys<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let url = self.jwks_url(io).await?;
        let answer = self.get(io, &url, "key-set").await?;
        let parsed = JwkSet::parse(&answer.body)
            .map_err(|why| Fail::failed_because(failed::F_PROTOCOL, why))?;
        if parsed.skipped > 0 {
            io.log(
                level::WARN,
                0,
                &format!(
                    "the key set carries {} entries that are not usable keys; they are skipped",
                    parsed.skipped
                ),
            );
        }
        self.hold_keys(parsed.set);
        Ok(())
    }

    /// One GET of a document the issuer serves: discovery or the key set, in the issuer class (`Config::issuer_egress`:
    /// OPEN_WEB with the public roots only, or DEFAULT carrying the operator CA, its only root, when the settings
    /// name one).
    async fn get<I: Io>(
        &self,
        io: &I,
        url: &str,
        what: &'static str,
    ) -> Result<crate::io::Answer, Fail> {
        let call = Call {
            method: "GET",
            url,
            headers: JSON_HEADERS,
            body: &[],
            max_body: MAX_BODY,
            trust: self.cfg.trust(),
            cert: None,
            egress: self.cfg.issuer_egress(),
        };
        let answer = io
            .call(&call)
            .await
            .map_err(|e| self.reports.unreached(io, e, what, url))?;
        if !(200..300).contains(&answer.status) {
            return Err(status_fail(what, &answer, io.now_s()));
        }
        Ok(answer)
    }

    /// The destination-refusal reports, shared with the login's token call.
    pub(crate) fn reports(&self) -> &Reports {
        &self.reports
    }
}
