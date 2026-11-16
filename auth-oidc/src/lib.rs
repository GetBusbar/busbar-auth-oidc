// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OIDC identity-provider auth plugin: validates JWT bearers against provider JWKS and serves
//! authorization-code + PKCE browser login. Asserts identity only; core owns policy and caching.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

mod claims;
mod config;
mod credential_json;
mod form;
mod http;
mod io;
mod jwks;
mod jwt;
mod keys;
mod login;
mod migrate;
mod verify;

#[cfg(test)]
mod settings_schema_tests;

#[cfg(test)]
mod tests;

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::typed::auth::{
    self, Answer, Auth, Deny, DescribeAuth, Facts, Header, Input, Later, Login, LoginIn, Methods,
    Now, Refreshed, Request, Sink,
};
use busbar_plugin_sdk::typed::{
    endpoint_purpose, Ctx, Describe, Endpoints, Fail, Full, Plugin, Settled,
};

use crate::claims::{Identity, Verifier};
use crate::io::{HostIo, Io};
use crate::keys::Provider;
use crate::verify::{judge_with, Verdict};

pub use crate::http::{errors, ERRORS};

const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

const AUTHORIZATION_HEADER: &str = "authorization";
const BEARER_SCHEME: &str = "Bearer";

/// Open OIDC auth plugin instance.
pub struct Oidc {
    provider: Provider,
    verifier: Verifier,
    settled: Option<String>,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc").finish_non_exhaustive()
    }
}

impl Oidc {
    fn over(settled: migrate::Settled) -> Self {
        let cfg = settled.config;
        let verifier = Verifier::new(&cfg.issuer, &cfg.audience, cfg.role_claim())
            .with_subject_claim(cfg.subject_claim());
        Oidc {
            provider: Provider::new(cfg),
            verifier,
            settled: settled.canonical,
        }
    }

    // Discovery is required when `jwks_url` is unset; when `jwks_url` is configured, warm keys
    // first so a slow discovery endpoint cannot prevent initial keys from loading.
    async fn warm<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let cfg = self.provider.config();
        if cfg.jwks_url.is_none() {
            self.provider.warm_discovery(io).await?;
            if let Err(e) = self.provider.warm_keys(io).await {
                io.log(
                    level::WARN,
                    0,
                    &format!("the key set could not be fetched at open: {}", e.text()),
                );
            }
        } else {
            if let Err(e) = self.provider.warm_keys(io).await {
                io.log(
                    level::WARN,
                    0,
                    &format!("the key set could not be fetched at open: {}", e.text()),
                );
            }
            if cfg.needs_discovery() {
                if let Err(e) = self.provider.warm_discovery(io).await {
                    io.log(
                        level::WARN,
                        0,
                        &format!("the discovery document could not be fetched: {}", e.text()),
                    );
                }
            }
        }
        Ok(())
    }

    async fn refreshed<I: Io>(&self, io: &I) -> Result<u64, Fail> {
        if let Err(e) = self.provider.refresh(io).await {
            io.log(
                level::WARN,
                0,
                &format!("the key set refresh failed: {}", e.text()),
            );
            return Err(e);
        }
        Ok(self.provider.config().jwks_ttl_secs())
    }
}

impl Plugin for Oidc {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        let settled = migrate::settle(settings)?;
        for note in &settled.notes {
            cx.services().log(level::INFO, note);
        }
        Ok(Oidc::over(settled))
    }

    async fn opened(self, cx: Ctx<'static>) -> Result<Self, Fail> {
        self.warm(&HostIo(cx)).await?;
        Ok(self)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        self.settled
            .as_ref()
            .map_or(Ok(()), |bag| out.config(bag.as_bytes()))
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = migrate::settle(settings)?;
        // Declare operator-written fetch origins as OPERATOR_INFRASTRUCTURE so core admits private IdPs.
        for url in settled.config.operator_fetches() {
            ends.fetch(&url, egress::OPERATOR_INFRASTRUCTURE);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path("/client_secret")
            .trust_path("/ca_cert_pem")
            .endpoint_path(endpoint_purpose::FETCH, "/issuer")
            .endpoint_path(endpoint_purpose::FETCH, "/jwks_url")
            .endpoint_path(endpoint_purpose::FETCH, "/token_endpoint")
            .endpoint_path(
                endpoint_purpose::BROWSER_REDIRECT,
                "/authorization_endpoint",
            )
            .errors(ERRORS)
            .carrier(AUTHORIZATION_HEADER, Some(BEARER_SCHEME), false);
    }
}

// SDK `VF_AUDIENCE` fact limit (bytes).
const VF_AUDIENCE_MAX: usize = 512;

pub(crate) trait IdentitySink {
    fn group(&mut self, group: &str) -> Result<(), Full>;
    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full>;
    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full>;
    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full>;
    fn audience(&mut self, audience: &str) -> Result<(), Full>;
}

impl<W: Sink> IdentitySink for auth::Identity<'_, W> {
    fn group(&mut self, group: &str) -> Result<(), Full> {
        auth::Identity::group(self, group)
    }

    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        auth::Identity::claim(self, name, value)
    }

    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        auth::Identity::expires_at_s(self, epoch_s)
    }

    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        auth::Identity::live_until_s(self, epoch_s)
    }

    fn audience(&mut self, audience: &str) -> Result<(), Full> {
        auth::Identity::audience(self, audience)
    }
}

pub(crate) fn identity_answer<S: IdentitySink>(id: &mut S, of: &Identity) -> Result<(), Full> {
    for group in &of.groups {
        id.group(group)?;
    }
    if let Some(name) = &of.name {
        id.claim("name", name.as_bytes())?;
    }
    Ok(())
}

/// Single bound audience fitting `VF_AUDIENCE`; multi-audience tokens state none.
pub(crate) fn stated_audience(identity: &Identity) -> Option<&str> {
    identity
        .audience
        .as_deref()
        .filter(|audience| (1..=VF_AUDIENCE_MAX).contains(&audience.len()))
}

// Never state `VF_BOUND`: this plugin does not verify sender-constraint proofs (RFC 9449).
pub(crate) fn verdict_answer<S: IdentitySink>(id: &mut S, of: &Identity) -> Result<(), Full> {
    identity_answer(id, of)?;
    id.expires_at_s(of.expires_at)?;
    id.live_until_s(of.expires_at.saturating_add(claims::CLOCK_SKEW_SECS as u64))?;
    stated_audience(of).map_or(Ok(()), |audience| id.audience(audience))
}

// Visible ASCII, space, or tab only (matches `HeaderValue::to_str`).
fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

// RFC 6750 §2.1: case-insensitive `Bearer` followed by one or more ASCII spaces.
fn bearer_of_text(text: &str) -> Option<&str> {
    let (scheme, token) = text.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case(BEARER_SCHEME) && !token.is_empty()).then_some(token)
}

#[derive(Debug, PartialEq, Eq)]
enum Presented<'a> {
    None,
    Token(&'a str),
    Several,
}

fn names_bearer(value: &[u8]) -> bool {
    value.split(|&b| b == b' ').next().is_some_and(|scheme| {
        scheme.len() < value.len() && scheme.eq_ignore_ascii_case(BEARER_SCHEME.as_bytes())
    })
}

// Any second Bearer header (even malformed) yields `Several` so ambiguous credentials fail closed.
fn presented<'r>(headers: impl IntoIterator<Item = Header<'r>>) -> Presented<'r> {
    let (mut bearers, mut found) = (0_usize, None);
    for Header { name, value } in headers {
        if !name.eq_ignore_ascii_case(AUTHORIZATION_HEADER) || !names_bearer(value) {
            continue;
        }
        bearers += 1;
        if bearers > 1 {
            return Presented::Several;
        }
        found = header_text(value).and_then(bearer_of_text);
    }
    found.map_or(Presented::None, Presented::Token)
}

impl Auth for Oidc {
    const METHODS: Methods = Methods::VERIFY.and(Methods::LOGIN).and(Methods::REFRESH);
    const FACTS: Facts = Facts::LOGIN_REDIRECT;

    fn verify<'w>(
        &self,
        cx: Ctx<'_>,
        req: &Request<'_>,
        v: auth::Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        let host = cx.services();
        let token = match presented(req.headers()) {
            Presented::None => return Err(Deny::NotMine.into()),
            Presented::Token(token) => token,
            Presented::Several => {
                host.log(
                    level::INFO,
                    "more than one Bearer credential presented; refused",
                );
                return Err(Deny::BadCredential.into());
            }
        };
        match judge_with(
            &HostIo(cx),
            || self.provider.keys(),
            &self.verifier,
            token,
            req.now_s,
        )? {
            Verdict::Identity(identity) => {
                if identity.unreadable_groups {
                    host.log(level::WARN, claims::UNREADABLE_GROUPS);
                }
                let mut id = v.allow(&identity.subject)?;
                verdict_answer(&mut id, &identity)?;
                Ok(id.done())
            }
            Verdict::NotMine(why) => {
                host.log(level::DEBUG, &why);
                Err(Deny::NotMine.into())
            }
            Verdict::Rejected { code, why } => {
                host.log(level::INFO, &format!("OIDC token rejected: {why}"));
                Err(code.into())
            }
            Verdict::KeysStale => Err(Deny::KeysStale.into()),
        }
    }

    async fn login<'w>(
        &self,
        cx: Ctx<'static>,
        step: auth::Step,
        input: Input<LoginIn<'_>>,
        out: Login<'w, Later>,
    ) -> Result<Answer<'w>, Fail> {
        let step = input.read(|i| login::Step::of(step, i))?;
        match login::login(&HostIo(cx), &self.provider, step).await? {
            login::Outcome::Redirect { url, state } => out.redirect(&url, &state),
            login::Outcome::Admit(identity) => {
                let mut id = out.allow(&identity.subject)?;
                identity_answer(&mut id, &identity)?;
                Ok(id.done())
            }
        }
    }

    async fn refresh(&self, cx: Ctx<'static>, out: &mut Refreshed<'_>) -> Result<(), Fail> {
        out.next_refresh_s(self.refreshed(&HostIo(cx)).await?)?;
        Ok(())
    }

    fn authorization_endpoint(&self) -> Option<&str> {
        self.provider.discovered_authorization()
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, Oidc, former_names: "oidc,busbar-auth-oidc-plugin");
