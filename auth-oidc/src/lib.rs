// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **OIDC auth module** for busbar — the first identity-provider auth PLUGIN. Validates an OpenID
//! Connect JWT (ID or access token) a caller presents as its bearer credential and maps it to a
//! [`busbar_contract::auth::Principal`]: verify the signature against the provider's JWKS, check
//! `iss`/`aud`/`exp`/`nbf`, and read the configured role claim (`groups` by default, or `roles` for
//! Entra app-roles) into the principal's ROLES. busbar's own `auth.role_bindings:` config then
//! resolves those roles to governance grants and admin scope; the module asserts identity only,
//! never policy. Signature verification runs on `ring`. A browser login is served through the
//! module's door ([`door::door`]).

#![deny(unsafe_code)]
#![deny(missing_docs)]

use busbar_contract::abi::sdk::cred::{Cred, FormBody};
use busbar_contract::auth::{AuthVerdict, BeginLogin, LoginHttpResponse, LoginOutcome, Principal};
use serde::Deserialize;
use serde_json::Value;
use std::borrow::Cow;
use std::time::{Duration, Instant};
use token_response::TokenResponse;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[macro_use]
mod flight;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod cache;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod discovery;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod door;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod fetch;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod jwks;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod jwt;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod open;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod stripes;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod token_response;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod verdicts;

pub(crate) use cache::{JwksCache, KeyError};
pub(crate) use discovery::{Discovery, Member};
pub(crate) use fetch::Fetch;
pub(crate) use flight::Step;

/// The default role/group claim name — the token claim read into the principal's ROLES when the
/// operator does not set `role_claim`, and the value the Entra >200-groups overage guard keys on.
const DEFAULT_ROLE_CLAIM: &str = "groups";
/// Default JWKS refetch bound (the kid-rotation rate limit) and JWKS TTL (not the verdict
/// cache's: [`verdicts`]).
const DEFAULT_MIN_REFETCH_SECS: u64 = 60;
const DEFAULT_JWKS_TTL_SECS: u64 = 3600;
/// Small clock-skew tolerance applied to `exp`/`nbf` (seconds) — standard practice so a few seconds of
/// clock drift between busbar and the IdP does not spuriously reject a just-issued or near-expiry
/// token.
const CLOCK_SKEW_SECS: i64 = 60;
/// Ceiling on the credential-cache TTL this module suggests via `Principal::ttl_secs`, the TTL its
/// own verdict cache ([`verdicts`]) holds an identity for. It equals that cache's default TTL and
/// must only ever shorten it, never lengthen it, bounding the stale-revocation window.
const MAX_CACHE_TTL_SECS: i64 = 300;
/// A host clock reading before this instant means the clock cannot be trusted at all — used to make
/// [`clock_or_fail_closed`] fail CLOSED on a broken-clock state such as a dead RTC booting a host
/// at the epoch, which would otherwise make `exp` checks pass for virtually any real token.
const CLOCK_SANITY_FLOOR_UNIX: i64 = 1_767_225_600;

/// Why no token can be judged while the host clock reads `i64::MAX` ([`clock_or_fail_closed`]).
const CLOCK_UNREADABLE: &str =
    "the host clock is unreadable or reads before 2026-01-01 (the clock \
     sanity floor), so no token can be judged; fix the host clock";

/// The operator's `identity-providers:` settings for this module, deserialized from the JSON the engine passes to
/// the plugin's `open`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OidcConfig {
    /// The token `iss` to require, EXACT match. For Entra:
    /// `https://login.microsoftonline.com/<tenant-id>/v2.0`.
    pub issuer: String,
    /// The audience a bearer's `aud` must CONTAIN (other audiences beside it are allowed, RFC 7519
    /// §4.1.3, RFC 9068 §4). For Entra this is the application (client) id.
    pub audience: String,
    /// The JWKS endpoint. Optional: when absent it is derived from the issuer's OIDC discovery
    /// document (`<issuer>/.well-known/openid-configuration` → `jwks_uri`), fetched at boot
    /// (`ready`), else by the first op that needs it.
    #[serde(default)]
    pub jwks_url: Option<String>,
    /// Which token claim carries the caller's roles/groups → the principal's ROLES. Default
    /// `groups`; set `roles` to use Entra app-roles (the bounded-count alternative that sidesteps the
    /// >200-groups overage).
    #[serde(default = "default_role_claim")]
    pub role_claim: String,
    /// JWKS refetch rate-limit (seconds) — the bound on the kid-rotation refetch. Default 60.
    #[serde(default = "default_min_refetch_secs")]
    pub jwks_min_refetch_secs: u64,
    /// JWKS cache TTL (seconds). Default 3600.
    #[serde(default = "default_ttl_secs")]
    pub jwks_ttl_secs: u64,
    /// An ADDITIONAL trusted root CA certificate (PEM), layered on top of the built-in public root
    /// store, for a self-hosted/internal-CA OIDC provider whose JWKS/discovery endpoint doesn't chain
    /// to a public root (e.g. an on-prem Keycloak signed by a corporate CA). Optional; absent means
    /// only the built-in public roots are trusted. Every need names it as its `trust_from`: the
    /// host's connector does the TLS, never this module. Certificate validation is never disabled
    /// by this — it only widens the trusted-root set.
    #[serde(default)]
    pub ca_cert_pem: Option<String>,

    /// The OAuth `client_id` presented on the authorize URL and the token exchange. Optional: when
    /// absent it defaults to [`OidcConfig::audience`] (the common confidential-client case where the
    /// app's client-id IS the token audience, e.g. Entra). The confidential-client SECRET is never
    /// here — the host lends it at `open` and it fills the token-exchange hop when it is sent.
    #[serde(default)]
    pub client_id: Option<String>,
    /// Extra OAuth scopes to request on the authorize URL, on top of the always-added `openid`.
    /// Empty by default. Deduplicated against `openid` when the URL is built.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The IdP `authorization_endpoint` (where the browser is redirected to log in). Optional: when
    /// absent it is discovered from the issuer's openid-configuration (issuer-match guarded). Absent
    /// AND undiscoverable ⇒ browser login is not available and `begin_login` fails closed.
    #[serde(default)]
    pub authorization_endpoint: Option<String>,
    /// The IdP `token_endpoint` (where the authorization code is exchanged for tokens). Optional:
    /// discovered from openid-configuration when absent. Absent AND undiscoverable ⇒ `complete_login`
    /// fails closed.
    #[serde(default)]
    pub token_endpoint: Option<String>,
}

/// The prefix of every principal id this module issues, ahead of the issuer namespace.
const PRINCIPAL_PREFIX: &str = "oidc-v2:";

fn default_role_claim() -> String {
    DEFAULT_ROLE_CLAIM.to_string()
}
fn default_min_refetch_secs() -> u64 {
    DEFAULT_MIN_REFETCH_SECS
}
fn default_ttl_secs() -> u64 {
    DEFAULT_JWKS_TTL_SECS
}

/// The pure token VERIFIER: config-derived policy (issuer/audience/role_claim), with the current time
/// passed to each check rather than held. Separated from the module and JWKS cache so the whole
/// verify path, signature aside, is unit testable with plain claim maps. Signature verification is [`jwt::verify_signature`].
pub(crate) struct OidcVerifier {
    issuer: String,
    /// The issuer as the principal id names it (base64url, no padding): encoded once here, not
    /// per verified token.
    issuer_namespace: String,
    audience: String,
    role_claim: String,
    /// Whether this verifier judges a browser-login `id_token` (OIDC Core 1.0 §3.1.3.7's
    /// authorized-party rules against `audience`, the client_id) rather than a bearer access token
    /// (RFC 9068 §4: `aud` contains the resource audience, no `azp` rule).
    id_token: bool,
}

impl OidcVerifier {
    /// The BEARER verifier: `issuer` exactly, an `aud` containing `audience` (RFC 7519 §4.1.3,
    /// RFC 9068 §4), roles from `role_claim`.
    pub fn new(
        issuer: impl Into<String>,
        audience: impl Into<String>,
        role_claim: impl Into<String>,
    ) -> Self {
        let issuer = issuer.into();
        Self {
            issuer_namespace: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                issuer.as_bytes(),
            ),
            issuer,
            audience: audience.into(),
            role_claim: role_claim.into(),
            id_token: false,
        }
    }

    /// The browser-login `id_token` verifier: as [`Self::new`] with the OAuth `client_id` as the
    /// audience, plus OIDC Core 1.0 §3.1.3.7's authorized-party rules against it.
    pub fn for_id_token(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        role_claim: impl Into<String>,
    ) -> Self {
        Self {
            id_token: true,
            ..Self::new(issuer, client_id, role_claim)
        }
    }

    /// Validate a decoded claims object (signature ALREADY verified) and build the [`Principal`].
    pub fn validate_claims(&self, claims: &Value, now_unix: i64) -> Result<Principal, String> {
        if now_unix == i64::MAX {
            return Err(CLOCK_UNREADABLE.to_string());
        }

        match claims.get("iss").and_then(Value::as_str) {
            Some(iss) if iss == self.issuer => {}
            Some(other) => {
                return Err(format!(
                    "token issuer '{}' does not match the configured issuer",
                    untrusted(other)
                ))
            }
            None => return Err("token has no 'iss' claim".to_string()),
        }

        let trusted = self.audience.as_str();
        let azp = claims.get("azp").and_then(Value::as_str);
        let aud_ok = match claims.get("aud") {
            Some(Value::String(s)) => s == trusted,
            Some(Value::Array(a)) => {
                let strings_only = a.iter().all(Value::is_string);
                let trusted_present = a.iter().any(|v| v.as_str() == Some(trusted));
                let has_untrusted_extra = a.iter().any(|v| v.as_str() != Some(trusted));
                strings_only
                    && trusted_present
                    && !(self.id_token && has_untrusted_extra && azp != Some(trusted))
            }
            _ => false,
        } && !(self.id_token && claims.get("azp").is_some() && azp != Some(trusted));
        if !aud_ok {
            return Err(if self.id_token {
                "token audience does not match the configured client (or lists an untrusted \
                 additional audience without an azp naming the trusted client)"
            } else {
                "token audience does not contain the configured audience"
            }
            .to_string());
        }

        let exp = match as_numeric_date_floor(claims.get("exp")) {
            Some(exp) if exp.saturating_add(CLOCK_SKEW_SECS) > now_unix => exp,
            Some(_) => return Err("token has expired".to_string()),
            None if claims.get("exp").is_none() => {
                return Err("token has no 'exp' claim".to_string())
            }
            None => return Err("token has an 'exp' claim that is not a NumericDate".to_string()),
        };

        match claims.get("nbf") {
            None | Some(Value::Null) => {}
            Some(raw) => match as_numeric_date_ceil(Some(raw)) {
                Some(nbf) if nbf.saturating_sub(CLOCK_SKEW_SECS) > now_unix => {
                    return Err("token is not yet valid (nbf in the future)".to_string());
                }
                Some(_) => {}
                None => {
                    return Err(
                        "token has an 'nbf' claim that is not a NumericDate; refusing to ignore a \
                         not-before constraint it cannot evaluate"
                            .to_string(),
                    );
                }
            },
        }

        if self.role_claim == DEFAULT_ROLE_CLAIM && is_groups_overage(claims) {
            return Err(
                "token carries an Entra groups OVERAGE marker (_claim_names/_claim_sources): the \
                 user is in too many groups to fit the token, so the 'groups' claim was omitted. \
                 busbar does not call the Graph API to expand it. Switch this app to APP-ROLES and \
                 set role_claim: roles (app-role assignments are bounded and ride in the token), or \
                 reduce the user's group count."
                    .to_string(),
            );
        }

        let groups = extract_string_list(claims.get(&self.role_claim));

        let subject = non_empty_claim(claims.get("oid"))
            .or_else(|| non_empty_claim(claims.get("sub")))
            .ok_or(
                "token has no non-empty 'oid' or 'sub' claim (both are absent or blank, so no \
                 IMMUTABLE identifier is available); refusing to derive identity from a mutable claim \
                 like preferred_username/upn/email or from an empty subject — this IdP is not OIDC \
                 Core 1.0 compliant (sub is a REQUIRED, non-empty claim)",
            )?;

        let name = claims
            .get("name")
            .and_then(Value::as_str)
            .or_else(|| claims.get("preferred_username").and_then(Value::as_str))
            .or_else(|| claims.get("upn").and_then(Value::as_str))
            .or_else(|| claims.get("email").and_then(Value::as_str))
            .map(str::to_string);

        // Subjects are unique only inside their verified issuer. Base64url prevents
        // the issuer's URL separators from entering the self-serve subject path;
        // its alphabet excludes ':' so the issuer/subject boundary is unambiguous.
        // Preserve the subject bytes and the existing self-serve subject checks.
        let identity_len = base64::encoded_len(self.issuer.len(), false)
            .and_then(|n| n.checked_add(PRINCIPAL_PREFIX.len() + 1)) // prefix + the `:` after the issuer
            .and_then(|n| n.checked_add(subject.len()));
        if identity_len.is_none_or(|n| u32::try_from(n).is_err()) {
            return Err("issuer-qualified principal exceeds the ABI identity byte bound".into());
        }
        let issuer_namespace = self.issuer_namespace.as_str();
        let mut id = String::with_capacity(
            PRINCIPAL_PREFIX.len() + issuer_namespace.len() + 1 + subject.len(),
        );
        id.push_str(PRINCIPAL_PREFIX);
        id.push_str(issuer_namespace);
        id.push(':');
        id.push_str(subject);
        let mut principal = Principal::from_id(id);
        principal.name = name;
        principal.roles = groups;

        principal.ttl_secs = Some(exp.saturating_sub(now_unix).clamp(0, MAX_CACHE_TTL_SECS) as u64);
        Ok(principal)
    }
}

/// The longest far-end or attacker string an error or log line repeats, in characters.
const UNTRUSTED_MAX: usize = 64;

/// A FAR-END string (a JWKS key's `kty`/`crv`, a discovery document's `issuer`) or an ATTACKER one
/// (a token's `alg`, `kid`, `crit`, `iss`) as an error or log line repeats it: escaped and capped
/// at [`UNTRUSTED_MAX`] characters, then `…`.
pub(crate) fn untrusted(s: &str) -> String {
    Untrusted(s).to_string()
}

/// [`untrusted`] as a log field writes it: the same text, formatted in place with no `String`
/// built first.
pub(crate) struct Untrusted<'a>(pub &'a str);

impl std::fmt::Display for Untrusted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write as _;
        let mut chars = self.0.chars();
        for c in chars.by_ref().take(UNTRUSTED_MAX) {
            for e in c.escape_debug() {
                f.write_char(e)?;
            }
        }
        if chars.next().is_some() {
            f.write_char('…')?;
        }
        Ok(())
    }
}

/// Where [`routed`] sends a token: this provider's, with its claims decoded, or another's.
enum Routed<'a> {
    /// The payload names exactly this provider's issuer: its claims, decoded once.
    Ours(Value),
    /// Not this provider's: the issuer it names, as a log prints it.
    Foreign(ForeignIssuer<'a>),
}

/// The issuer a token that is not this provider's names, as a log prints it: escaped and capped
/// ([`untrusted`]), or `<none>` for a payload with no string `iss` (or that is not JSON).
enum ForeignIssuer<'a> {
    Named(std::borrow::Cow<'a, str>),
    None,
}

impl std::fmt::Display for ForeignIssuer<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Named(iss) => Untrusted(iss).fmt(f),
            Self::None => f.write_str("<none>"),
        }
    }
}

/// Issuer routing over the UNVERIFIED claims `payload`. A token naming another issuer (every
/// request a chain hands this provider for another IdP) is answered by [`iss_probe`] with no
/// claims document built; one naming this issuer has its claims decoded once, here, and that
/// document is what the claims checks read after the signature. Same answers as decoding the
/// payload as a `Value` and reading its `iss`.
fn routed<'a>(payload: &'a [u8], issuer: &str) -> Routed<'a> {
    let probed = iss_probe::iss(payload);
    if let Some(Some(iss)) = &probed {
        if iss != issuer {
            let Some(Some(iss)) = probed else {
                unreachable!("matched above")
            };
            return Routed::Foreign(ForeignIssuer::Named(iss));
        }
    }
    if matches!(probed, Some(None)) {
        return Routed::Foreign(ForeignIssuer::None);
    }
    // This provider's issuer, or a payload the probe leaves to the full decoder: decoded as a
    // `Value`, which decides.
    let Ok(claims) = serde_json::from_slice::<Value>(payload) else {
        return Routed::Foreign(ForeignIssuer::None);
    };
    match claims.get("iss").and_then(Value::as_str) {
        Some(iss) if iss == issuer => Routed::Ours(claims),
        Some(iss) => Routed::Foreign(ForeignIssuer::Named(std::borrow::Cow::Owned(
            iss.to_string(),
        ))),
        None => Routed::Foreign(ForeignIssuer::None),
    }
}

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod iss_probe;

/// Detect the Entra groups-overage markers. Present ⇒ the token deliberately omitted the groups claim.
fn is_groups_overage(claims: &Value) -> bool {
    let names_has_groups = claims
        .get("_claim_names")
        .and_then(Value::as_object)
        .is_some_and(|o| o.contains_key("groups"));
    names_has_groups
        || claims.get("_claim_sources").is_some()
            && claims.get("groups").is_none()
            && claims.get("_claim_names").is_some()
}

/// Read a claim as a string ONLY if it is present and not empty/whitespace-only. Used for the
/// identity anchor (`oid`/`sub`), where a blank value is no identity at all and must be treated
/// like an absent claim.
fn non_empty_claim(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.trim().is_empty())
}

/// Read an `exp` claim as a JWT NumericDate (RFC 7519 §2), FLOORING any fractional part. `as_i64`
/// alone treats a spec-legal fractional value (e.g. `exp: 1700000000.5`) as ABSENT, so this falls
/// back to `as_f64`. Flooring never rounds an expiry later, so a token never outlives its stated
/// `exp`.
fn as_numeric_date_floor(v: Option<&Value>) -> Option<i64> {
    as_numeric_date(v, f64::floor)
}

/// Read an `nbf` claim as a JWT NumericDate (RFC 7519 §2), CEILING any fractional part. Same
/// `as_i64`→`as_f64` fallback as [`as_numeric_date_floor`], but the opposite rounding direction, so
/// a token never becomes valid before its stated `nbf`.
fn as_numeric_date_ceil(v: Option<&Value>) -> Option<i64> {
    as_numeric_date(v, f64::ceil)
}

/// Shared NumericDate reader: integer fast path, else `as_f64` rounded via `round` (floor for `exp`,
/// ceil for `nbf`), so a spec-legal fractional NumericDate is honored in the conservative direction
/// for its bound rather than silently dropped as absent.
fn as_numeric_date(v: Option<&Value>, round: impl Fn(f64) -> f64) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_f64().map(|f| round(f) as i64))
}

/// Read a claim as a list of strings. Accepts a JSON array of strings OR a single string (one
/// role, taken whole). Anything else yields an empty list.
fn extract_string_list(v: Option<&Value>) -> Vec<String> {
    if v.is_some_and(|value| match value {
        Value::String(_) => false,
        Value::Array(values) => values.iter().any(|value| !value.is_string()),
        _ => true,
    }) {
        tracing::warn!(
            module = "oidc",
            "OIDC role claim contains unreadable values; only string roles are used"
        );
    }
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// A `begin_login` request, borrowed: what the door lends, read without copying it.
pub(crate) struct BeginParts<'a> {
    pub(crate) redirect_uri: &'a str,
    pub(crate) state: &'a str,
    pub(crate) code_challenge: &'a str,
    pub(crate) nonce: Option<&'a str>,
    pub(crate) scopes: &'a [String],
}

/// The runtime OIDC auth module: a verifier, the JWKS cache and the issuer's discovery document.
pub(crate) struct OidcModule {
    verifier: OidcVerifier,
    /// The verifier for the browser-login `id_token`: the same issuer and role claim, but the
    /// audience is the OAuth `client_id`. With `client_id` unset it resolves to `audience`, so the
    /// two verifiers are identical.
    login_verifier: OidcVerifier,
    jwks: JwksCache,
    discovery: Discovery,
    /// The identities this module verified for bearer credentials, held for their TTL
    /// ([`verdicts`]).
    verdicts: verdicts::VerdictCache,
    /// The config, retained so the browser-login path can read the client-id, scopes, and the
    /// authorize/token endpoints, and the JWKS url when it is configured.
    cfg: OidcConfig,
    /// The destination refusals already raised as the door's declared diagnostic
    /// ([`Self::first_report`]): each is raised once per module, not once per request.
    reported: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl OidcModule {
    /// Construct from parsed (and [`check_jwks_url`]-checked) config. Nothing is fetched here: the
    /// JWKS, and the discovery document when a URL is not configured, are fetched at boot
    /// (`ready`), else by the first op that needs them.
    pub fn new(cfg: &OidcConfig) -> Self {
        Self {
            verifier: OidcVerifier::new(&cfg.issuer, &cfg.audience, &cfg.role_claim),
            login_verifier: OidcVerifier::for_id_token(
                &cfg.issuer,
                resolved_client_id(cfg),
                &cfg.role_claim,
            ),
            jwks: JwksCache::new(
                Duration::from_secs(cfg.jwks_min_refetch_secs),
                Duration::from_secs(cfg.jwks_ttl_secs),
            ),
            discovery: Discovery::new(Duration::from_secs(cfg.jwks_min_refetch_secs)),
            verdicts: verdicts::VerdictCache::default(),
            cfg: cfg.clone(),
            reported: std::sync::Mutex::default(),
        }
    }

    /// Whether the destination refusal `why` is met for the first time by this module: the door
    /// raises it as its declared diagnostic only then, so a refusal every request meets is audited
    /// once, not per request.
    pub fn first_report(&self, why: &str) -> bool {
        self.reported
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(why.to_string())
    }

    /// Have the issuer's discovery document asked for again at its next use (`refresh`), the one
    /// held serving until then.
    pub fn rediscover(&self) {
        self.discovery.expire();
    }

    /// Drop every cached verdict (`refresh`, the admin cache flush): how many there were.
    pub fn flush_verdicts(&self) -> usize {
        self.verdicts.flush()
    }

    /// Drop the cached verdicts whose TTL ran out a while before `now` and give their memory back
    /// (every `tick`): how many went.
    pub fn sweep_verdicts(&self, now: Instant) -> usize {
        self.verdicts.sweep(now)
    }

    /// How often `tick` asks to run: the JWKS refetch bound (`jwks_min_refetch_secs`, 60 s by
    /// default), at least one second.
    pub fn tick_period(&self) -> Duration {
        Duration::from_secs(self.cfg.jwks_min_refetch_secs.max(1))
    }

    /// The tick refreshes ahead of the TTL: the key set is fetched again once it is within one
    /// tick period of its TTL (`jwks_ttl_secs`, 3600 s by default), on the caller's ticket and
    /// rate-limited like every fetch, so the request that finds the set stale is not the one that
    /// waits on its refresh.
    pub fn refresh_ahead(&self, now: Instant, io: &mut dyn Fetch) -> Step<Result<(), String>> {
        let url = match self.jwks_url(now, io) {
            Step::Ready(Err(error)) => {
                tracing::warn!(module = "oidc", error = %error, "OIDC refresh cannot resolve its key endpoint");
                return Step::Ready(Err(error));
            }
            Step::Ready(Ok(url)) => url,
            Step::Pending => return Step::Pending,
            Step::Wait => return Step::Wait,
        };
        self.jwks.refresh_ahead(&url, self.tick_period(), now, io)
    }

    /// Whether the settings name an operator CA (`ca_cert_pem`, non-empty): the module's requests
    /// then go out on the needs that trust it, else on the public set.
    pub fn anchored(&self) -> bool {
        self.cfg
            .ca_cert_pem
            .as_deref()
            .is_some_and(|p| !p.is_empty())
    }

    /// The JWKS url: the configured `jwks_url`, or the discovery document's `jwks_uri`.
    pub fn jwks_url(&self, now: Instant, io: &mut dyn Fetch) -> Step<Result<Cow<'_, str>, String>> {
        let url = step_ok!(self.endpoint(self.cfg.jwks_url.as_ref(), "jwks_uri", now, io));
        Step::Ready(url.ok_or_else(|| {
            "OIDC discovery document has no 'jwks_uri'; set jwks_url explicitly".to_string()
        }))
    }

    /// The host's `ready` (after `open`, before any listener binds; boot awaits it): boot-time
    /// discovery, the JWKS url from the issuer's discovery document (an explicit `jwks_url` skips
    /// it), a failure refusing boot, then the key set's best-effort warm-up.
    pub fn ready(&self, now: Instant, io: &mut dyn Fetch) -> Step<Result<(), String>> {
        let url = step_ok!(self.jwks_url(now, io));

        match self.jwks.warm(&url, now, io) {
            Step::Pending => Step::Pending,
            Step::Wait => Step::Wait,
            Step::Ready(_) => Step::Ready(Ok(())),
        }
    }

    /// The login endpoint `configured`, else the discovery document's `field` (the SAME
    /// issuer-match-guarded document [`Self::jwks_url`] reads); `None` when the document omits it
    /// too, so that half of browser login is unavailable and fails closed.
    fn endpoint<'a>(
        &'a self,
        configured: Option<&'a String>,
        field: &str,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Option<Cow<'a, str>>, String>> {
        if let Some(url) = configured {
            return Step::Ready(Ok(Some(Cow::Borrowed(url))));
        }
        let doc = step_ok!(self.discovery.document(&self.cfg, now, io));
        let url = match doc.member(field) {
            None | Some(Member::Absent) => return Step::Ready(Ok(None)),
            Some(Member::Text(url)) => url,
            Some(Member::Other) => {
                return Step::Ready(Err(format!(
                    "OIDC discovery document's {field} must be a URL string"
                )));
            }
        };

        if let Some(setting) = discovered_setting(field) {
            if let Err(why) = discovered_secure(field, setting, url) {
                io.refused(&why);
                return Step::Ready(Err(why));
            }
        }
        Step::Ready(Ok(Some(Cow::Owned(url.to_string()))))
    }

    /// The IdP `authorization_endpoint`: configured, or discovered.
    pub fn authorization_endpoint(
        &self,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Option<String>, String>> {
        let configured = self.cfg.authorization_endpoint.as_ref();
        let url = step_ok!(self.endpoint(configured, "authorization_endpoint", now, io));
        Step::Ready(Ok(url.map(Cow::into_owned)))
    }

    /// The IdP `token_endpoint`: configured, or discovered.
    pub fn token_endpoint(
        &self,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Option<String>, String>> {
        let configured = self.cfg.token_endpoint.as_ref();
        let url = step_ok!(self.endpoint(configured, "token_endpoint", now, io));
        Step::Ready(Ok(url.map(Cow::into_owned)))
    }

    /// Verify a login token-endpoint response into an identity. Parses the token endpoint's JSON,
    /// extracts the `id_token`, and reuses the full verify path to produce a [`Principal`],
    /// checking the OAuth `client_id` as the audience rather than the bearer `audience`.
    pub fn identity_from_token_response(
        &self,
        resp: &LoginHttpResponse,
        now_unix: i64,
        now_mono: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<LoginOutcome, String>> {
        if !(200..300).contains(&resp.status) {
            if let (400 | 401, Some(code)) = (resp.status, oauth_error(&resp.body)) {
                if matches!(code, "invalid_client" | "unauthorized_client") {
                    tracing::warn!(
                        module = "oidc",
                        status = resp.status,
                        error = code,
                        "OIDC token endpoint refused this client (check client_id and the client secret); login declined"
                    );
                } else {
                    tracing::info!(
                        module = "oidc",
                        status = resp.status,
                        error = code,
                        "OIDC token endpoint refused the login's code; login declined"
                    );
                }
                return Step::Ready(Ok(LoginOutcome::Reject));
            }
            tracing::warn!(
                module = "oidc",
                status = resp.status,
                "OIDC token endpoint is unavailable; login refused as an outage"
            );
            return Step::Ready(Err(format!(
                "the identity provider is unavailable: its token endpoint answered HTTP {}",
                resp.status
            )));
        }
        let body = match TokenResponse::parse(&resp.body) {
            Ok(b) => b,
            Err(e) => {
                tracing::warn!(module = "oidc", error = %e, "OIDC token endpoint response is not JSON; login unavailable");
                return Step::Ready(Err(e));
            }
        };
        let Some(id_token) = body.id_token.as_deref().map(String::as_str) else {
            tracing::warn!(
                module = "oidc",
                "OIDC token endpoint response carries no id_token; login unavailable"
            );
            return Step::Ready(Err(
                "OIDC token endpoint response carries no id_token".to_string()
            ));
        };

        let verdict =
            step_ok!(self.verify_with(&self.login_verifier, id_token, now_unix, now_mono, io));
        Step::Ready(Ok(match verdict {
            AuthVerdict::Identify(p) => LoginOutcome::Identify(p),

            AuthVerdict::Reject => LoginOutcome::Reject,
            AuthVerdict::Pass => {
                tracing::warn!(
                    module = "oidc",
                    "the IdP's id_token is not a JWT naming this provider's issuer; login declined"
                );
                LoginOutcome::Reject
            }
        }))
    }

    /// The full verification of one presented bearer credential → an [`AuthVerdict`]: none
    /// presented, one that is not a JWT, or a JWT whose (unverified) `iss` is not this provider's
    /// issuer, is not ours (`Pass`, to the next auth in the chain); a JWT naming this provider's
    /// issuer is verified in full, and any failure of the token is a `Reject`.
    #[cfg(test)]
    pub fn verify(
        &self,
        token: Option<&str>,
        now_unix: i64,
        now_mono: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<AuthVerdict, String>> {
        if let Some(hit) = token.and_then(|t| self.cached(t, now_unix)) {
            let mut principal = Principal::clone(&hit.principal);
            principal.ttl_secs = hit.ttl_secs;
            return Step::Ready(Ok(AuthVerdict::Identify(principal)));
        }
        Step::Ready(step!(self.judge(token, now_unix, now_mono, io)).map(Judged::into_verdict))
    }

    /// The credential cache: the identity a bearer this module identified within its TTL
    /// verified as, and the TTL it has left, answered with no decode, parse or signature check and
    /// no request.
    #[cfg(test)]
    pub fn cached(&self, token: &str, now_unix: i64) -> Option<verdicts::Hit> {
        self.cached_with(token, now_unix, |principal, ttl_secs| verdicts::Hit {
            principal: std::sync::Arc::clone(principal),
            ttl_secs,
        })
    }

    /// [`Self::cached`], answered by `f` over the identity held and its remaining TTL, under the
    /// cache's read lock (no reference taken on the identity). A credential with fewer than two
    /// `.` is never held, since only an identity is cached and only a compact JWS (exactly two)
    /// identifies, so it misses with no digest computed.
    pub fn cached_with<R>(
        &self,
        token: &str,
        now_unix: i64,
        f: impl FnOnce(&std::sync::Arc<Principal>, Option<u64>) -> R,
    ) -> Option<R> {
        if !jwt::may_be_compact(token) {
            return None;
        }
        self.verdicts.with_hit(token, now_unix, f)
    }

    /// [`Self::verify`] past its cache: the credential judged, an identity cached.
    pub fn judge(
        &self,
        token: Option<&str>,
        now_unix: i64,
        now_mono: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Judged, String>> {
        let Some(token) = token else {
            tracing::debug!(
                module = "oidc",
                "no bearer presented: nothing for this provider; passed to the next auth"
            );
            return Step::Ready(Ok(Judged::Pass));
        };
        let generation = self.verdicts.generation();
        let verdict = step!(self.verify_with(&self.verifier, token, now_unix, now_mono, io));
        Step::Ready(verdict.map(|verdict| match verdict {
            AuthVerdict::Identify(principal) => {
                // One identity, shared by the answer and the cache: no copy of its strings.
                let principal = std::sync::Arc::new(principal);
                self.verdicts
                    .hold(token, &principal, now_unix, now_mono, generation);
                Judged::Identify(principal)
            }
            AuthVerdict::Pass => Judged::Pass,
            AuthVerdict::Reject => Judged::Reject,
        }))
    }

    /// [`Self::verify`] against an explicit claim `verifier`: the bearer path passes the
    /// `audience` verifier, the browser-login path the `client_id` one.
    fn verify_with(
        &self,
        verifier: &OidcVerifier,
        token: &str,
        now_unix: i64,
        now_mono: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<AuthVerdict, String>> {
        let Some(payload) = jwt::payload(token).map(zeroize::Zeroizing::new) else {
            tracing::debug!(
                module = "oidc",
                "bearer is not a JWT: not this provider's credential; passed to the next auth"
            );
            return Step::Ready(Ok(AuthVerdict::Pass));
        };

        let claims = match routed(&payload, &verifier.issuer) {
            Routed::Ours(claims) => claims,
            Routed::Foreign(other) => {
                tracing::debug!(
                    module = "oidc",
                    token_issuer = %other,
                    "OIDC token names an issuer that is not this provider's issuer: not this \
                     provider's credential; passed to the next auth"
                );
                return Step::Ready(Ok(AuthVerdict::Pass));
            }
        };

        if now_unix == i64::MAX {
            tracing::warn!(
                module = "oidc",
                "the host clock is unreadable; the token cannot be judged"
            );
            return Step::Ready(Err(CLOCK_UNREADABLE.to_string()));
        }

        // The payload was decoded above, and its claims with it: the split decodes the header and
        // the signature only.
        let parts = match jwt::split_signed(token) {
            Ok(p) => p,
            Err(e) => {
                tracing::info!(module = "oidc", reason = "malformed", error = %e, "OIDC token naming this provider's issuer is malformed; rejected");
                return Step::Ready(Ok(AuthVerdict::Reject));
            }
        };
        let kid = parts.header.kid.as_deref().unwrap_or_default();

        let url = match step!(self.jwks_url(now_mono, io)) {
            Ok(url) => url,
            Err(e) => {
                tracing::warn!(module = "oidc", error = %e, "OIDC key set is unavailable; the token cannot be judged");
                return Step::Ready(Err(e));
            }
        };

        let alg = Some(parts.header.alg.as_str());
        let signed = step!(self.jwks.with_key_for(&url, kid, alg, now_mono, io, |key| {
            jwt::verify_signature(&parts, key)
        }));
        match signed {
            Ok(()) => {}
            Err(KeyError::Unavailable(e)) => {
                tracing::warn!(module = "oidc", error = %e, "OIDC key set is unavailable; the token cannot be judged");
                return Step::Ready(Err(e));
            }
            Err(KeyError::Mismatch(e)) => {
                tracing::info!(module = "oidc", reason = "signature", error = %e, "OIDC token rejected: no key in the key set verifies it");
                return Step::Ready(Ok(AuthVerdict::Reject));
            }
        }

        // The claims routing decoded: the same payload bytes `jwt::claims` would decode, and
        // they decoded, so its "malformed claims" refusal cannot be met here.
        drop(parts);

        Step::Ready(Ok(match verifier.validate_claims(&claims, now_unix) {
            Ok(principal) => AuthVerdict::Identify(principal),
            Err(e) => {
                tracing::info!(module = "oidc", reason = "claims", error = %e, "OIDC token rejected: its claims do not validate");
                AuthVerdict::Reject
            }
        }))
    }

    /// Start browser login: the CORE has already minted PKCE `state`/`code_challenge` and the
    /// `nonce`; answer the IdP authorize URL to redirect to. Fails closed (`Reject`) when no
    /// `authorization_endpoint` is configured or discovered.
    pub fn begin_login(
        &self,
        req: &BeginLogin,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<LoginOutcome, String>> {
        self.begin_parts(
            &BeginParts {
                redirect_uri: &req.redirect_uri,
                state: &req.state,
                code_challenge: &req.code_challenge,
                nonce: req.nonce.as_deref(),
                scopes: &req.scopes,
            },
            now,
            io,
        )
    }

    /// [`Self::begin_login`] over the request as the door lends it, borrowed.
    pub fn begin_parts(
        &self,
        req: &BeginParts<'_>,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<LoginOutcome, String>> {
        let Some(nonce) = req.nonce.filter(|n| !n.is_empty()) else {
            tracing::warn!(
                module = "oidc",
                "begin_login carries no nonce; browser login refused"
            );
            return Step::Ready(Err(
                "oidc: begin_login carries no nonce, so the login's id_token could never be bound \
                 to it; browser login refused"
                    .to_string(),
            ));
        };
        let Some(endpoint) = step_ok!(self.authorization_endpoint(now, io)) else {
            tracing::warn!(
                module = "oidc",
                "no authorization_endpoint is configured and the discovery document names none; \
                 browser login refused"
            );
            return Step::Ready(Ok(LoginOutcome::Reject));
        };

        Step::Ready(Ok(LoginOutcome::Authorize(authorize_url(
            &self.cfg,
            &endpoint,
            req.scopes,
            req.redirect_uri,
            req.state,
            req.code_challenge,
            Some(nonce),
        ))))
    }

    /// The callback's token request: its `code`, `redirect_uri` and `code_verifier`, and the lent
    /// client `secret` (if any), as the form [`token_form`] builds. `None` (fail closed) for a
    /// callback lacking any of the three.
    pub fn token_exchange(
        &self,
        code: Option<&str>,
        redirect_uri: Option<&str>,
        code_verifier: Option<&str>,
        secret: Option<&Cred>,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Option<TokenRequest>, String>> {
        let (Some(code), Some(redirect_uri), Some(code_verifier)) =
            (code, redirect_uri, code_verifier)
        else {
            let absent: Vec<&str> = [
                ("code", code.is_none()),
                ("redirect_uri", redirect_uri.is_none()),
                ("code_verifier", code_verifier.is_none()),
            ]
            .into_iter()
            .filter_map(|(name, missing)| missing.then_some(name))
            .collect();

            tracing::info!(module = "oidc", absent = %absent.join(", "), "OIDC callback lacks fields the token exchange needs; login declined");
            return Step::Ready(Ok(None));
        };
        let Some(url) = step_ok!(self.token_endpoint(now, io)) else {
            tracing::warn!(module = "oidc", "no token_endpoint is configured and the discovery document names none; login unavailable");
            return Step::Ready(Err(
                "no token_endpoint is configured and the discovery document names none".to_string(),
            ));
        };
        let form = token_form(&self.cfg, &url, code, redirect_uri, code_verifier, secret);
        Step::Ready(Ok(Some(TokenRequest { url, form })))
    }
}

/// A bearer judged ([`OidcModule::judge`]): an [`AuthVerdict`] whose identity is the one the
/// verdict cache holds.
#[derive(Debug)]
pub(crate) enum Judged {
    /// Identified as this principal.
    Identify(std::sync::Arc<Principal>),
    /// Not this provider's credential.
    Pass,
    /// This provider's credential, and it fails.
    Reject,
}

impl Judged {
    /// As the [`AuthVerdict`] it is.
    #[cfg(test)]
    pub fn into_verdict(self) -> AuthVerdict {
        match self {
            Self::Identify(p) => AuthVerdict::Identify(std::sync::Arc::unwrap_or_clone(p)),
            Self::Pass => AuthVerdict::Pass,
            Self::Reject => AuthVerdict::Reject,
        }
    }
}

/// The callback's token request: the token endpoint and the form it is sent. The form's values
/// (the code, the code_verifier) are wiped when it drops, and the client secret is sealed in it:
/// the SDK writes it into the request body and nowhere else.
#[derive(Debug)]
pub(crate) struct TokenRequest {
    /// The token endpoint.
    pub url: String,
    /// The `application/x-www-form-urlencoded` body.
    pub form: FormBody,
}

/// Whether `json` opens with an object: its first byte past JSON whitespace is `{`. A JSON
/// decoder then still checks the whole document; this refuses the array (or scalar) a serde
/// derive would otherwise read a struct from.
pub(crate) fn is_json_object(json: &[u8]) -> bool {
    json.iter()
        .find(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        .is_some_and(|b| *b == b'{')
}

/// The nonce binding: `true` when the token endpoint's `body`
/// carries no `id_token`, or carries one whose (unverified) payload names `nonce` as its `nonce`
/// claim, compared in constant time.
pub(crate) fn nonce_binds(body: &str, nonce: &str) -> bool {
    if nonce.is_empty() {
        return false;
    }
    let Some(id_token) = TokenResponse::parse(body).ok().and_then(|r| r.id_token) else {
        return true;
    };
    let claimed = id_token
        .split('.')
        .nth(1)
        .and_then(|p| jwt::decode_wiped(p).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|c| c.get("nonce").and_then(Value::as_str).map(str::to_string));
    claimed.is_some_and(|c| busbar_contract::constant_time_eq(&c, nonce))
}

/// The RFC 6749 §5.2 error codes a token endpoint answers a refused exchange with.
const OAUTH_ERRORS: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
];

/// The RFC 6749 §5.2 error a token-endpoint `body` carries, as a log may print it: the allow-listed
/// code; `None` for any other string, or a body that is not a JSON object with a string `error`.
fn oauth_error(body: &str) -> Option<&'static str> {
    #[derive(Deserialize)]
    struct ErrorBody {
        error: String,
    }
    if !is_json_object(body.as_bytes()) {
        return None;
    }
    let code = serde_json::from_str::<ErrorBody>(body).ok()?.error;
    OAUTH_ERRORS.iter().find(|c| **c == code).copied()
}

/// The OAuth `client_id` to present: the explicit `client_id`, else the `audience` (the common
/// confidential-client case where the app's client-id IS the token audience).
fn resolved_client_id(cfg: &OidcConfig) -> String {
    cfg.client_id
        .clone()
        .unwrap_or_else(|| cfg.audience.clone())
}

/// The space-delimited `scope` value: always `openid` first, then the configured scopes and the
/// login's `extra` ones, deduped (each entry as given, as 1.5.5 sent it). A blank entry is left
/// out: a scope-token is never empty (RFC 6749 §3.3), and the settings refuse one at load.
fn scope_value(cfg: &OidcConfig, extra: &[String]) -> String {
    let mut scopes = vec!["openid"];
    for s in cfg.scopes.iter().chain(extra) {
        if !s.trim().is_empty() && !scopes.contains(&s.as_str()) {
            scopes.push(s);
        }
    }
    scopes.join(" ")
}

/// Percent-encode `s` for use as a URL QUERY-component value (RFC 3986 unreserved set kept literal,
/// everything else `%`-escaped). Used only for the authorize URL.
fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// The OAuth **authorization-code** authorize URL at `endpoint`: `response_type=code`, `client_id`,
/// PKCE `code_challenge_method=S256`, and `nonce` when present, the login's `extra` scopes
/// requested beside `cfg`'s. Structurally cannot contain a `client_secret`.
fn authorize_url(
    cfg: &OidcConfig,
    endpoint: &str,
    extra: &[String],
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    nonce: Option<&str>,
) -> String {
    let client_id = resolved_client_id(cfg);
    let scope = scope_value(cfg, extra);

    let sep = if endpoint.contains('?') { '&' } else { '?' };
    let mut url = format!(
        "{endpoint}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        pct(&client_id),
        pct(redirect_uri),
        pct(&scope),
        pct(state),
        pct(code_challenge),
    );
    if let Some(nonce) = nonce {
        url.push_str(&format!("&nonce={}", pct(nonce)));
    }
    url
}

/// THE TOKEN REQUEST'S FORM (`url`'s authorization-code grant): `grant_type=authorization_code`,
/// `code`, `redirect_uri`, `code_verifier`, `client_id`, then the lent client `secret` sealed as
/// `client_secret`. With no secret lent the field is left out rather than sent empty.
pub(crate) fn token_form(
    cfg: &OidcConfig,
    url: &str,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    secret: Option<&Cred>,
) -> FormBody {
    let form = FormBody::new()
        .public("grant_type", "authorization_code")
        .public("code", code)
        .public("redirect_uri", redirect_uri)
        .public("code_verifier", code_verifier)
        .public("client_id", &resolved_client_id(cfg));
    match secret {
        Some(secret) => form.sealed(
            "client_secret",
            &secret.clone().require_secure_if(
                url.split_once("://")
                    .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https")),
            ),
        ),
        None => form,
    }
}

/// The fail-closed mapping every clock reading takes (the request's timestamp, the host's
/// `clock.now`, the tests' `now_unix`): a reading at or above [`CLOCK_SANITY_FLOOR_UNIX`] passes
/// through, anything below becomes `i64::MAX`.
pub(crate) fn clock_or_fail_closed(t: i64) -> i64 {
    if t >= CLOCK_SANITY_FLOOR_UNIX {
        t
    } else {
        i64::MAX
    }
}

/// The setting an operator configures to name a discovered endpoint's URL themselves: the discovery
/// fields whose URL the module FETCHES (`jwks_uri`, `token_endpoint`) or sends the browser to
/// (`authorization_endpoint`), and so holds to https ([`discovered_secure`]). `None` for any other
/// field.
fn discovered_setting(field: &str) -> Option<&'static str> {
    match field {
        "jwks_uri" => Some("jwks_url"),
        "token_endpoint" => Some("token_endpoint"),
        "authorization_endpoint" => Some("authorization_endpoint"),
        _ => None,
    }
}

/// A DISCOVERED ENDPOINT'S SCHEME (OIDC Discovery 1.0 §3, RFC 9700 §4): a `field` URL the issuer's
/// discovery document names is taken on ANY host, but only over https (plain http only to a
/// loopback host). WHERE it may go is the destination guard's.
pub(crate) fn discovered_secure(field: &str, setting: &str, url: &str) -> Result<(), String> {
    let Ok(parsed) = url::Url::parse(url) else {
        return Err(fetch::refusal(
            "?",
            &format!("cannot be read: the discovery document's {field} is not a URL"),
        ));
    };
    if url.chars().any(char::is_control)
        || (field == "authorization_endpoint" && parsed.fragment().is_some())
    {
        return Err(fetch::refusal(
            parsed.host_str().unwrap_or("?"),
            &format!("names an invalid {field}: control characters and authorization fragments are not allowed"),
        ));
    }
    if parsed.scheme() == "https" || (parsed.scheme() == "http" && is_loopback_host(&parsed)) {
        return Ok(());
    }
    Err(fetch::refusal(
        parsed.host_str().unwrap_or("?"),
        &format!(
            "is named over {}: a {field} the discovery document names must be https (plain http \
             only to loopback); set {setting} to name another URL",
            parsed.scheme().escape_debug()
        ),
    ))
}

/// The configured `jwks_url`, checked. Absent is fine (discovery names it), and so is `https`.
pub(crate) fn check_jwks_url(cfg: &OidcConfig) -> Result<(), String> {
    let Some(url) = &cfg.jwks_url else {
        return Ok(());
    };
    let parsed = url::Url::parse(url)
        .map_err(|_| "settings.jwks_url: must be a valid https URL".to_string())?;
    if parsed.scheme() != "https" {
        return Err(
            "settings.jwks_url: must be an https URL; signing keys require TLS".to_string(),
        );
    }
    Ok(())
}

/// Whether the parsed URL's host is loopback: an IPv4 literal in 127.0.0.0/8, the IPv6 literal
/// `::1`, or the `localhost` name or a name under it, a trailing dot and case ignored. It reads the
/// parsed host only and makes no DNS lookup.
fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(v4)) => v4.is_loopback(),
        Some(url::Host::Ipv6(v6)) => v6.is_loopback(),
        Some(url::Host::Domain(name)) => {
            let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
            name == "localhost" || name.ends_with(".localhost")
        }
        None => false,
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "tests/script.rs"]
mod script;

#[cfg(test)]
#[path = "tests/destination_tests.rs"]
mod destination_tests;

/// The validated plugin entry and its generated registration descriptor.
pub use door::{door, MACRO_DOOR};

// The test-only allocator observes wiping; no runtime unsafe exemption.
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "tests/token_wipe.rs"]
mod token_wipe;

#[cfg(test)]
#[path = "tests/entra_live_check.rs"]
mod entra_live_check;
