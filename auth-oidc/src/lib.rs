// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! # busbar-auth-oidc: the OIDC identity-provider auth plugin (MIN-3, `kind: auth`)
//!
//! Validates an OpenID Connect JWT (an ID or access token) a caller presents as its bearer credential and maps it to
//! an identity: verify the signature against the provider's JWKS, check `iss`, `aud`, `exp` and `nbf`, and read the
//! configured role claim (`groups` by default, or `roles` for Entra app-roles) into the identity's groups. Core's
//! `auth.role_bindings:` then resolves those groups to governance grants and admin scope: the plugin asserts
//! identity only, never policy. It also serves the browser login (the authorization-code flow with PKCE).
//!
//! ## One plugin, three methods
//!
//! [`Oidc`] implements the SDK's typed `Auth` kind trait and `Plugin`:
//!
//! * `verify` (sync, pure compute, no Need): the `authorization` Bearer, read as a JWT. A token that is not a JWT or
//!   names another issuer is `NOT_MINE`; one naming this issuer is verified through the host's `verify` against the keys
//!   held, and any failure is `BAD_CREDENTIAL` (`EXPIRED` for an `exp` in the past). A key id the held key set does
//!   not name is `KEYS_STALE`: core refreshes once and asks again. The answer states `F_EXPIRES_AT_S` (the token's
//!   `exp`); this plugin names no cache time, so core's default applies, bounded by that expiry.
//! * `login` (async, `FB_LOGIN_REDIRECT`): BEGIN answers the authorize URL, COMPLETE the token exchange and the
//!   verified `id_token`'s identity (module `login`). Keys fetched for a login retry stay local to that request.
//! * `refresh` (async): re-fetch discovery when a setting omits an endpoint, re-fetch the key set, and state
//!   `F_NEXT_REFRESH_S`.
//!
//! **Core owns the rest** (IF §12.2, §12.28, §17 P r21 to r23): the verdict cache (this plugin holds none, and has no
//! `verdicts` module), the redaction of secrets, the single-flight and rate limit of a refresh, the retry and the
//! page a login outage shows. Discovery, the key set and the token call go out as FETCH Needs. A request to an origin
//! the operator wrote (`issuer`, `jwks_url`, `token_endpoint`: the D_ENDPOINT_PATH `fetch` positions) states egress
//! OPERATOR_INFRASTRUCTURE, which `check` declares, so it may reach a private identity provider. Any other origin
//! (one only the discovery document names) keeps 1.5.5's class: OPEN_WEB for discovery and the key set (public roots
//! only), or DEFAULT when an operator CA is set (the open-web class refuses an added anchor; core trusts that CA
//! alone), and DEFAULT for the token call; there the host's private-address refusal applies. The host supplies HTTP
//! and cryptography and enforces destination policy (TRANSPORT-SECURITY-POLICY §5). Through `Endpoints`, `check`
//! declares the discovery URL when needed and the JWKS and token URLs when configured. The authorization URL goes
//! to the browser as a redirect (D_ENDPOINT_PATH `browser-redirect`), and the host checks URLs learned from
//! discovery at fetch time.
//!
//! ## `open` is the migration
//!
//! There is no `migrate` method or entry (round 31). `open` and `check` read the settings through [`migrate`] on
//! every load path (boot, reload, admin install): the retired `jwks_min_refetch_secs` is dropped with a report line
//! and the canonical settings go back through `Plugin::settled`. The plugin holds no data, so it has no data marker
//! to refuse as newer. A reload is a new `open`; the old instance serves until the swap.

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
use crate::verify::{judge, Verdict};

pub use crate::http::{errors, ERRORS};

/// The settings JSON Schema core validates the bound settings against before `check` and `open` (D_SCHEMA). It covers
/// every shape `check` accepts, the older one included (round 31).
const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// The request line the Bearer arrives on (lower-case), as `Bearer <token>`.
const AUTHORIZATION_HEADER: &str = "authorization";
/// The scheme word the `authorization` line's value starts with (the carrier's DC_SCHEME).
const BEARER_SCHEME: &str = "Bearer";

/// One open instance: the provider it holds (settings, keys, discovery) and the verifier built from the settings.
pub struct Oidc {
    provider: Provider,
    verifier: Verifier,
    /// The canonical settings, when `open` converted an older shape.
    settled: Option<String>,
    /// The authorization endpoint discovery named at open, when the settings name none (stated once, row 26).
    authorization: Option<String>,
}

impl std::fmt::Debug for Oidc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oidc").finish_non_exhaustive()
    }
}

impl Oidc {
    /// An instance over `settled`'s settings, holding no key yet.
    fn over(settled: migrate::Settled) -> Self {
        let cfg = settled.config;
        let verifier = Verifier::new(&cfg.issuer, &cfg.audience, cfg.role_claim())
            .with_subject_claim(cfg.subject_claim());
        Oidc {
            provider: Provider::new(cfg),
            verifier,
            settled: settled.canonical,
            authorization: None,
        }
    }

    /// Fetch what `verify` needs before the first request: the discovery document (a failure refuses boot when the
    /// settings do not name the key-set URL, since nothing could then verify) and the key set (best effort: an
    /// unreachable provider at boot is an outage that `refresh` and the first KEYS_STALE retry).
    async fn warm<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let cfg = self.provider.config();
        if cfg.jwks_url.is_none() {
            self.provider.warm_discovery(io).await?;
        } else if cfg.needs_discovery() {
            if let Err(e) = self.provider.warm_discovery(io).await {
                io.log(
                    level::WARN,
                    0,
                    &format!("the discovery document could not be fetched: {}", e.text()),
                );
            }
        }
        if let Err(e) = self.provider.warm_keys(io).await {
            io.log(
                level::WARN,
                0,
                &format!("the key set could not be fetched at open: {}", e.text()),
            );
        }
        Ok(())
    }

    /// INTERFACE-MOVE row 26: when the operator gave no `authorization_endpoint` (the issuer alone), the endpoint
    /// the discovery document named at open, stated once as the open answer's last record (AUTHORIZATION_ENDPOINT);
    /// core pins its origin for the generation as the one origin a browser login may be sent to. Nothing when the
    /// setting is present (core reads it at its browser-redirect position) or discovery named none. Never re-stated
    /// at refresh: a reload opens, discovers and states again.
    fn discovered_authorization(&self) -> Option<String> {
        if self.provider.config().authorization_endpoint.is_some() {
            return None;
        }
        self.provider
            .discovered()
            .and_then(|found| found.authorization_endpoint.clone())
    }

    /// The `refresh` body over any host: the seconds until the next refresh.
    async fn refreshed<I: Io>(&self, io: &I) -> Result<u64, Fail> {
        self.provider.refresh(io).await?;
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

    async fn opened(mut self, cx: Ctx<'static>) -> Result<Self, Fail> {
        self.warm(&HostIo(cx)).await?;
        self.authorization = self.discovered_authorization();
        Ok(self)
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        // The discovered authorization endpoint follows, last (`Auth::authorization_endpoint`).
        self.settled
            .as_ref()
            .map_or(Ok(()), |bag| out.config(bag.as_bytes()))
    }

    fn check(_cx: Ctx<'static>, settings: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let settled = migrate::settle(settings)?;
        // G4-PRIVATE-IDP: every URL the operator wrote that this instance dials is declared in the
        // operator-infrastructure class, the one core admits only at an origin written at a declared `fetch` position.
        for url in settled.config.operator_fetches() {
            ends.fetch(&url, egress::OPERATOR_INFRASTRUCTURE);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.secret_path("/client_secret")
            .trust_path("/ca_cert_pem")
            // INTERFACE-MOVE row 17 (row 13 folded in): the settings whose operator-written value names a host this
            // instance dials (the issuer's discovery document, the key set, the token endpoint) or sends a browser to.
            .endpoint_path(endpoint_purpose::FETCH, "/issuer")
            .endpoint_path(endpoint_purpose::FETCH, "/jwks_url")
            .endpoint_path(endpoint_purpose::FETCH, "/token_endpoint")
            // The operator's authorization endpoint names the origin a browser login is sent to; with none there,
            // the open states the discovered one (row 26).
            .endpoint_path(
                endpoint_purpose::BROWSER_REDIRECT,
                "/authorization_endpoint",
            )
            .errors(ERRORS)
            // The credential line (D_CARRIER): core strips it upstream whatever the verdict.
            .carrier(AUTHORIZATION_HEADER, Some(BEARER_SCHEME), false);
    }
}

/// The longest VF_AUDIENCE text a verify answer may state (busbar-plugin-sdk auth `VF_AUDIENCE`: at most 512 bytes).
const VF_AUDIENCE_MAX: usize = 512;

/// The groups and the `name` claim of an admitted identity, after its subject (a verify's and a login's).
fn identity_answer<W: Sink>(id: &mut auth::Identity<'_, W>, of: &Identity) -> Result<(), Full> {
    for group in &of.groups {
        id.group(group)?;
    }
    if let Some(name) = &of.name {
        id.claim("name", name.as_bytes())?;
    }
    Ok(())
}

/// The audience a verify answer states as VF_AUDIENCE: the one audience the token is bound to, when it names
/// exactly one and that text fits the fact; a multi-audience token states none.
pub(crate) fn stated_audience(identity: &Identity) -> Option<&str> {
    identity
        .audience
        .as_deref()
        .filter(|audience| (1..=VF_AUDIENCE_MAX).contains(&audience.len()))
}

/// The OK answer of a verify for a verified identity, after its subject: ID_GROUP*, ID_CLAIM(name)?,
/// F_EXPIRES_AT_S, and the E01 verdict facts this plugin can state truthfully: VF_LIVE_UNTIL (the token's `exp`: the
/// verdict stands until then) and VF_AUDIENCE ([`stated_audience`]). VF_BOUND is never stated: this plugin verifies
/// no sender-constraint proof (RFC 9449), so it never claims one was verified.
fn verdict_answer<W: Sink>(id: &mut auth::Identity<'_, W>, of: &Identity) -> Result<(), Full> {
    identity_answer(id, of)?;
    id.expires_at_s(of.expires_at)?;
    id.live_until_s(of.expires_at)?;
    stated_audience(of).map_or(Ok(()), |audience| id.audience(audience))
}

/// A field value as header text (as `HeaderValue::to_str`): visible ASCII, space or tab; any other byte makes the
/// value no text at all.
fn header_text(value: &[u8]) -> Option<&str> {
    if !value
        .iter()
        .all(|&b| b == b'\t' || (0x20..0x7f).contains(&b))
    {
        return None;
    }
    std::str::from_utf8(value).ok()
}

/// The token of an `Authorization` value known to be header text, in the Bearer scheme: the scheme matched
/// case-insensitively, the token non-empty. The separator is one or more ASCII spaces (RFC 6750 §2.1); all later
/// bytes are the token.
fn bearer_of_text(text: &str) -> Option<&str> {
    let (scheme, token) = text.split_once(' ')?;
    let token = token.trim_start_matches(' ');
    (scheme.eq_ignore_ascii_case(BEARER_SCHEME) && !token.is_empty()).then_some(token)
}

/// What the request's `authorization` lines come to.
#[derive(Debug, PartialEq, Eq)]
enum Presented<'a> {
    /// No Bearer: another scheme or no line at all, not this plugin's credential.
    None,
    /// Exactly one Bearer.
    Token(&'a str),
    /// More than one Bearer: which one is meant is not decidable.
    Several,
}

/// Whether an `authorization` value names the Bearer scheme, whatever bytes follow the scheme word.
fn names_bearer(value: &[u8]) -> bool {
    value.split(|&b| b == b' ').next().is_some_and(|scheme| {
        scheme.len() < value.len() && scheme.eq_ignore_ascii_case(BEARER_SCHEME.as_bytes())
    })
}

/// The Bearer the request's `headers` present. Every line naming the Bearer scheme counts toward
/// [`Presented::Several`], even one whose token is not header text: which credential is meant is then not decidable.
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

    /// Judge the Bearer. The `authorization` line is declared (`D_CARRIER`), so core strips it upstream whatever
    /// the verdict and keys its verdict cache on it.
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
        let keys = self.provider.keys();
        match judge(
            &HostIo(cx),
            keys.as_deref(),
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
        self.authorization.as_deref()
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, Oidc, former_names: "oidc,busbar-auth-oidc-plugin");
