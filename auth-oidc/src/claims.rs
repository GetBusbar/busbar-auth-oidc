// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The pure claims verifier: the configured policy (issuer, audience, role claim) and the claims of a token whose
//! signature has ALREADY verified, judged at the time the request carries. No state, no I/O: the whole check, the
//! signature aside, is unit testable with plain claim documents.
//!
//! The plugin asserts identity only, never policy: core's role bindings resolve the groups it reports to grants and
//! admin scope. And it keeps no verdict cache: core owns it (IF §12.28), keyed on the credential bytes, and bounds
//! it by the `F_EXPIRES_AT_S` this verdict states.

use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::config::DEFAULT_ROLE_CLAIM;

/// Small clock-skew tolerance applied to `exp` and `nbf` (seconds): standard practice, so a few seconds of drift
/// between busbar and the IdP does not spuriously reject a just-issued or near-expiry token.
pub(crate) const CLOCK_SKEW_SECS: i64 = 60;

/// A clock reading before this instant means the clock cannot be trusted at all (2026-01-01): a dead RTC booting a
/// host at the epoch would otherwise make `exp` checks pass for virtually any real token. [`clock_or_fail_closed`]
/// maps such a reading to `i64::MAX`, which no token is judged at.
pub(crate) const CLOCK_SANITY_FLOOR_UNIX: i64 = 1_767_225_600;

/// Why no token can be judged while the clock reads `i64::MAX` ([`clock_or_fail_closed`]).
pub(crate) const CLOCK_UNREADABLE: &str =
    "the host clock reads before 2026-01-01 (the clock sanity floor), so no token can be judged; fix the host clock";

/// The prefix of every identity id this plugin issues, ahead of the issuer namespace.
pub(crate) const PRINCIPAL_PREFIX: &str = "oidc-v2:";

/// The longest far-end or attacker string a log line repeats, in characters.
const UNTRUSTED_MAX: usize = 64;

/// The fail-closed mapping every clock reading takes: a reading at or above [`CLOCK_SANITY_FLOOR_UNIX`] passes
/// through, anything below becomes `i64::MAX`.
pub(crate) fn clock_or_fail_closed(t: i64) -> i64 {
    if t >= CLOCK_SANITY_FLOOR_UNIX {
        t
    } else {
        i64::MAX
    }
}

/// A FAR-END string (a JWKS key's `kty`, a discovery document's `issuer`) or an ATTACKER one (a token's `alg`,
/// `kid`, `iss`) as a log line repeats it: escaped and capped at [`UNTRUSTED_MAX`] characters, then `...`.
pub(crate) fn untrusted(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    for c in chars.by_ref().take(UNTRUSTED_MAX) {
        out.extend(c.escape_debug());
    }
    if chars.next().is_some() {
        out.push('\u{2026}');
    }
    out
}

/// The identity a verified token comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// `oidc-v2:` + base64url(issuer) + `:` + the token's `oid` or `sub`.
    pub subject: String,
    /// The display name, when the token carries one.
    pub name: Option<String>,
    /// The role claim's strings.
    pub groups: Vec<String>,
    /// The token's `exp`, whole seconds since the epoch.
    pub expires_at: u64,
    /// Whether the role claim held values that are not strings (ignored, and worth a log line).
    pub unreadable_groups: bool,
}

/// Why the claims do not validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// The token has expired (`exp` is past, beyond the skew).
    Expired,
    /// Any other claim failure, as the words a log line gives it.
    Claims(String),
}

impl Rejection {
    /// The words for a log line.
    pub(crate) fn words(&self) -> &str {
        match self {
            Rejection::Expired => "token has expired",
            Rejection::Claims(why) => why,
        }
    }
}

fn claims_fail(why: impl Into<String>) -> Rejection {
    Rejection::Claims(why.into())
}

/// The pure token VERIFIER: config-derived policy, with the current time passed to each check rather than held.
pub(crate) struct Verifier {
    issuer: String,
    /// The issuer as the identity id names it (base64url, no padding), encoded once here.
    issuer_namespace: String,
    audience: String,
    role_claim: String,
    /// Whether this verifier judges a browser-login `id_token` (OIDC Core 1.0 §3.1.3.7's authorized-party rules
    /// against `audience`, the client id) rather than a bearer access token (RFC 9068 §4: `aud` contains the
    /// resource audience, no `azp` rule).
    id_token: bool,
}

impl Verifier {
    /// The BEARER verifier: `issuer` exactly, an `aud` containing `audience` (RFC 7519 §4.1.3, RFC 9068 §4), groups
    /// from `role_claim`.
    pub(crate) fn new(issuer: &str, audience: &str, role_claim: &str) -> Self {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
        Self {
            issuer_namespace: URL_SAFE_NO_PAD.encode(issuer.as_bytes()),
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            role_claim: role_claim.to_owned(),
            id_token: false,
        }
    }

    /// The browser-login `id_token` verifier: as [`Self::new`] with the OAuth `client_id` as the audience, plus OIDC
    /// Core 1.0 §3.1.3.7's authorized-party rules against it.
    pub(crate) fn for_id_token(issuer: &str, client_id: &str, role_claim: &str) -> Self {
        Self {
            id_token: true,
            ..Self::new(issuer, client_id, role_claim)
        }
    }

    /// The issuer this verifier requires.
    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Validate a decoded claims object (signature ALREADY verified) and build the [`Identity`].
    ///
    /// # Errors
    /// [`Rejection::Expired`] for an `exp` in the past, [`Rejection::Claims`] for every other failure.
    pub(crate) fn validate(&self, claims: &Value, now_unix: i64) -> Result<Identity, Rejection> {
        if now_unix == i64::MAX {
            return Err(claims_fail(CLOCK_UNREADABLE));
        }
        match claims.get("iss").and_then(|v| v.as_str()) {
            Some(iss) if iss == self.issuer => {}
            Some(other) => {
                return Err(claims_fail(format!(
                    "token issuer '{}' does not match the configured issuer",
                    untrusted(other)
                )))
            }
            None => return Err(claims_fail("token has no 'iss' claim")),
        }
        self.check_audience(claims)?;
        let exp = match numeric_date(claims.get("exp"), f64::floor) {
            Some(exp) if exp.saturating_add(CLOCK_SKEW_SECS) > now_unix => exp,
            Some(_) => return Err(Rejection::Expired),
            None if claims.get("exp").is_none() => {
                return Err(claims_fail("token has no 'exp' claim"))
            }
            None => {
                return Err(claims_fail(
                    "token has an 'exp' claim that is not a NumericDate",
                ))
            }
        };
        match claims.get("nbf") {
            None => {}
            Some(raw) if raw.is_null() => {}
            Some(raw) => match numeric_date(Some(raw), f64::ceil) {
                Some(nbf) if nbf.saturating_sub(CLOCK_SKEW_SECS) > now_unix => {
                    return Err(claims_fail("token is not yet valid (nbf in the future)"));
                }
                Some(_) => {}
                None => {
                    return Err(claims_fail(
                        "token has an 'nbf' claim that is not a NumericDate; refusing to ignore a \
                         not-before constraint it cannot evaluate",
                    ));
                }
            },
        }
        if self.role_claim == DEFAULT_ROLE_CLAIM && is_groups_overage(claims) {
            return Err(claims_fail(
                "token carries an Entra groups OVERAGE marker (_claim_names/_claim_sources): the user is \
                 in too many groups to fit the token, so the 'groups' claim was omitted. busbar does not \
                 call the Graph API to expand it. Switch this app to APP-ROLES and set role_claim: roles \
                 (app-role assignments are bounded and ride in the token), or reduce the user's group \
                 count.",
            ));
        }
        let (groups, unreadable_groups) = string_list(claims.get(self.role_claim.as_str()));
        let subject = non_empty_claim(claims.get("oid"))
            .or_else(|| non_empty_claim(claims.get("sub")))
            .ok_or_else(|| {
                claims_fail(
                    "token has no non-empty 'oid' or 'sub' claim (both are absent or blank, so no \
                     IMMUTABLE identifier is available); refusing to derive identity from a mutable claim \
                     like preferred_username/upn/email or from an empty subject: this IdP is not OIDC \
                     Core 1.0 compliant (sub is a REQUIRED, non-empty claim)",
                )
            })?;
        let name = ["name", "preferred_username", "upn", "email"]
            .into_iter()
            .find_map(|k| claims.get(k).and_then(|v| v.as_str()))
            .map(str::to_owned);
        // Subjects are unique only inside their verified issuer. Base64url keeps the issuer's URL separators out of
        // the subject path; its alphabet excludes ':' so the issuer/subject boundary is unambiguous.
        let mut id = String::with_capacity(
            PRINCIPAL_PREFIX.len() + self.issuer_namespace.len() + 1 + subject.len(),
        );
        id.push_str(PRINCIPAL_PREFIX);
        id.push_str(&self.issuer_namespace);
        id.push(':');
        id.push_str(subject);
        Ok(Identity {
            subject: id,
            name,
            groups,
            expires_at: u64::try_from(exp).unwrap_or(0),
            unreadable_groups,
        })
    }

    /// The `aud` rule: a string equal to the audience, or a list of strings containing it (and, for an `id_token`,
    /// no untrusted additional audience without an `azp` naming the trusted client).
    fn check_audience(&self, claims: &Value) -> Result<(), Rejection> {
        let trusted = self.audience.as_str();
        let azp = claims.get("azp").and_then(|v| v.as_str());
        let listed = match claims.get("aud") {
            Some(aud) => match aud.as_str() {
                Some(s) => s == trusted,
                None => match aud.as_array() {
                    Some(list) => {
                        let strings_only = list.iter().all(|v| v.is_str());
                        let trusted_present = list.iter().any(|v| v.as_str() == Some(trusted));
                        let untrusted_extra = list.iter().any(|v| v.as_str() != Some(trusted));
                        strings_only
                            && trusted_present
                            && !(self.id_token && untrusted_extra && azp != Some(trusted))
                    }
                    None => false,
                },
            },
            None => false,
        };
        let ok = listed && !(self.id_token && claims.get("azp").is_some() && azp != Some(trusted));
        if ok {
            return Ok(());
        }
        Err(claims_fail(if self.id_token {
            "token audience does not match the configured client (or lists an untrusted additional \
             audience without an azp naming the trusted client)"
        } else {
            "token audience does not contain the configured audience"
        }))
    }
}

/// Detect the Entra groups-overage markers. Present means the token deliberately omitted the groups claim.
fn is_groups_overage(claims: &Value) -> bool {
    let names_has_groups = claims
        .get("_claim_names")
        .and_then(|names| names.get("groups"))
        .is_some();
    names_has_groups
        || claims.get("_claim_sources").is_some()
            && claims.get("groups").is_none()
            && claims.get("_claim_names").is_some()
}

/// A claim as a string ONLY if it is present and not empty or whitespace-only: the identity anchor (`oid` and
/// `sub`), where a blank value is no identity at all.
fn non_empty_claim(v: Option<&Value>) -> Option<&str> {
    v.and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty())
}

/// A claim as a JWT NumericDate (RFC 7519 §2): an integer, else a fractional value rounded by `round` (floor for
/// `exp`, ceiling for `nbf`, the conservative direction for each bound, so a token never outlives its `exp` nor
/// becomes valid before its `nbf`).
fn numeric_date(v: Option<&Value>, round: impl Fn(f64) -> f64) -> Option<i64> {
    let v = v?;
    v.as_i64().or_else(|| v.as_f64().map(|f| round(f) as i64))
}

/// A claim as a list of strings: a JSON array of strings or a single string (one role, taken whole); anything else
/// is empty. The flag says the claim held values that are not strings, which are ignored.
fn string_list(v: Option<&Value>) -> (Vec<String>, bool) {
    let Some(v) = v else {
        return (Vec::new(), false);
    };
    if let Some(s) = v.as_str() {
        return (vec![s.to_owned()], false);
    }
    match v.as_array() {
        Some(list) => {
            let mut all_strings = true;
            let mut out = Vec::with_capacity(list.len());
            for item in list.iter() {
                match item.as_str() {
                    Some(s) => out.push(s.to_owned()),
                    None => all_strings = false,
                }
            }
            (out, !all_strings)
        }
        None => (Vec::new(), true),
    }
}
