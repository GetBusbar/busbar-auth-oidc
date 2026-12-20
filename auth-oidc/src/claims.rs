// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The pure claims verifier: the configured policy (issuer, audience, role claim) and the claims of a token whose
//! signature has ALREADY verified, judged at the time the request carries. No state, no I/O: the whole check, the
//! signature aside, is unit testable with plain claim documents.
//!
//! The plugin asserts identity only, never policy: core's role bindings resolve the groups it reports to grants and
//! admin scope. And it keeps no verdict cache: core owns it (IF §12.28), keyed on the credential bytes, and bounds
//! it by the `F_EXPIRES_AT_S` this verdict states.

use std::fmt::{self, Write};
use std::sync::Arc;

use crate::credential_json::{Claims, Text};

use crate::config::{SubjectClaim, DEFAULT_ROLE_CLAIM};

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

/// A FAR-END string (a discovery document's `issuer`) or an ATTACKER one (a token's `alg`,
/// `iss`) as a log line repeats it: escaped and capped at [`UNTRUSTED_MAX`] characters, then `…` (U+2026).
pub(crate) fn untrusted(s: &str) -> impl fmt::Display + '_ {
    fmt::from_fn(move |f| {
        let mut chars = s.chars();
        for c in chars.by_ref().take(UNTRUSTED_MAX) {
            c.escape_debug().try_for_each(|e| f.write_char(e))?;
        }
        if chars.next().is_some() {
            f.write_char('\u{2026}')?;
        }
        Ok(())
    })
}

/// The identity a verified token comes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// `oidc-v2:` + base64url(issuer) + `:` + the token's pinned subject claim (`sub` or `oid`).
    pub subject: String,
    /// The display name: the first nonblank of `name`, `preferred_username`, `upn` and `email`.
    pub name: Option<String>,
    /// The role claim's strings.
    pub groups: Vec<String>,
    /// The token's `exp`, whole seconds since the epoch.
    pub expires_at: u64,
    /// The one audience the token is bound to, when its `aud` names exactly one (a string, or a list of one): the
    /// configured audience, which the `aud` rule proved it is. `None` for a token naming several: which of them a
    /// route wants is core's to judge, so none is stated (E01 VF_AUDIENCE, phase 1).
    pub audience: Option<Arc<str>>,
    /// Whether the role claim held values that are not strings (ignored, and worth a log line).
    pub unreadable_groups: bool,
}

/// Why the claims do not validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rejection {
    /// The token has expired (`exp` is past, beyond the skew).
    Expired,
    /// Any other claim failure, as the words a log line gives it.
    Claims(&'static str),
}

impl Rejection {
    /// The words for a log line.
    pub(crate) fn words(&self) -> &'static str {
        match self {
            Rejection::Expired => "token has expired",
            Rejection::Claims(why) => why,
        }
    }
}

/// The pure token VERIFIER: config-derived policy, with the current time passed to each check rather than held.
pub(crate) struct Verifier {
    issuer: String,
    /// The issuer as the identity id names it (base64url, no padding), encoded once here.
    issuer_namespace: String,
    audience: Arc<str>,
    role_claim: String,
    /// The one immutable identity claim pinned for this issuer (`sub` or `oid`).
    subject_claim: SubjectClaim,
    /// Whether to enforce the browser-login ID token requirements (OIDC Core 1.0 §§2 and 3.1.3.7).
    id_token: bool,
}

/// The log line for a role claim holding values that are not strings.
pub(crate) const UNREADABLE_GROUPS: &str =
    "the role claim holds values that are not strings; only string roles are used";

impl Verifier {
    /// The BEARER verifier: `issuer` exactly, an `aud` containing `audience` (RFC 7519 §4.1.3, RFC 9068 §4), groups
    /// from `role_claim`, principal identity pinned to `sub` by default.
    pub(crate) fn new(issuer: &str, audience: &str, role_claim: &str) -> Self {
        Self {
            issuer_namespace: busbar_plugin_sdk::codec::base64url_encode(issuer.as_bytes()),
            issuer: issuer.to_owned(),
            audience: Arc::from(audience),
            role_claim: role_claim.to_owned(),
            subject_claim: SubjectClaim::Sub,
            id_token: false,
        }
    }

    /// The browser-login `id_token` verifier requires `iat` and `sub` and trusts only the OAuth `client_id` in
    /// `aud` and `azp`.
    pub(crate) fn for_id_token(issuer: &str, client_id: &str, role_claim: &str) -> Self {
        Self {
            id_token: true,
            ..Self::new(issuer, client_id, role_claim)
        }
    }

    /// Pin the immutable claim (`sub` or `oid`) read for this issuer's Busbar principal.
    pub(crate) fn with_subject_claim(mut self, subject_claim: SubjectClaim) -> Self {
        self.subject_claim = subject_claim;
        self
    }

    /// The issuer this verifier requires.
    pub(crate) fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Validate the claims of a token `judge` has taken this far (its `iss` IS [`Self::issuer`], its signature
    /// verified, `now_unix` a clock reading that passed [`clock_or_fail_closed`]) and build the [`Identity`].
    ///
    /// # Errors
    /// [`Rejection::Expired`] for an `exp` in the past, [`Rejection::Claims`] for every other failure.
    #[cfg(test)]
    pub(crate) fn validate(
        &self,
        claims: &impl Claims,
        now_unix: i64,
    ) -> Result<Identity, Rejection> {
        self.validate_with_typ(claims, now_unix, None)
    }

    /// Validate the claims of a token with the JOSE header's `typ` parameter, when present.
    ///
    /// # Errors
    /// [`Rejection::Expired`] for an `exp` in the past, [`Rejection::Claims`] for every other failure.
    pub(crate) fn validate_with_typ(
        &self,
        claims: &impl Claims,
        now_unix: i64,
        header_typ: Option<&str>,
    ) -> Result<Identity, Rejection> {
        if !self.id_token {
            let media = header_typ.map(strip_application_media_prefix);
            let is_event_typ = media.is_some_and(|t| {
                t.eq_ignore_ascii_case("secevent+jwt") || t.eq_ignore_ascii_case("logout+jwt")
            });
            if is_event_typ {
                return Err(Rejection::Claims(
                    "event or logout token is not accepted as a bearer access token",
                ));
            }
            let is_id_typ = media.is_some_and(|t| {
                t.eq_ignore_ascii_case("id_token") || t.eq_ignore_ascii_case("id+jwt")
            });
            let has_hash_claim = ["at_hash", "c_hash", "s_hash"]
                .iter()
                .any(|c| claims.has(c) && !claims.is_null(c));
            // OIDC hash claims (`at_hash`, `c_hash`, `s_hash`) and explicit ID/event `typ` values
            // reliably identify non-access tokens on bearer verification. Do not reject `nonce` here,
            // because some IdPs (e.g. Keycloak, PingFederate) copy `nonce` into `typ: "JWT"` access tokens.
            if is_id_typ || has_hash_claim {
                return Err(Rejection::Claims(
                    "ID token is not accepted as a bearer access token",
                ));
            }
        }
        let single_audience = self.check_audience(claims)?;
        let exp = match claims.number("exp", f64::floor) {
            Some(exp) if exp.saturating_add(CLOCK_SKEW_SECS) > now_unix => exp,
            Some(_) => return Err(Rejection::Expired),
            None if !claims.has("exp") => {
                return Err(Rejection::Claims("token has no 'exp' claim"))
            }
            None => {
                return Err(Rejection::Claims(
                    "token has an 'exp' claim that is not a NumericDate",
                ))
            }
        };
        if claims.has("nbf") && !claims.is_null("nbf") {
            match claims.number("nbf", f64::ceil) {
                Some(nbf) if nbf.saturating_sub(CLOCK_SKEW_SECS) > now_unix => {
                    return Err(Rejection::Claims(
                        "token is not yet valid (nbf in the future)",
                    ));
                }
                Some(_) => {}
                None => {
                    return Err(Rejection::Claims(
                        "token has an 'nbf' claim that is not a NumericDate; refusing to ignore a \
                         not-before constraint it cannot evaluate",
                    ));
                }
            }
        }
        if self.id_token && !claims.is_number("iat") {
            return Err(Rejection::Claims("ID token requires a numeric 'iat' claim"));
        }
        let sub = || non_empty_claim(claims.string("sub"));
        let id_token_sub = if self.id_token {
            Some(
                sub()
                    .filter(|value| value.is_ascii() && value.len() <= 255)
                    .ok_or(Rejection::Claims(
                        "ID token requires a nonblank ASCII 'sub' claim of at most 255 characters",
                    ))?,
            )
        } else {
            None
        };
        if self.role_claim == DEFAULT_ROLE_CLAIM && is_groups_overage(claims) {
            return Err(Rejection::Claims(
                "token carries an Entra groups OVERAGE marker (_claim_names.groups or hasgroups): the user is \
                 in too many groups to fit the token, so the 'groups' claim was omitted. busbar does not \
                 call the Graph API to expand it. Switch this app to APP-ROLES and set role_claim: roles \
                 (app-role assignments are bounded and ride in the token), or reduce the user's group \
                 count.",
            ));
        }
        let (groups, unreadable_groups) = string_list(claims, &self.role_claim);
        let subject = match self.subject_claim {
            SubjectClaim::Sub => id_token_sub.or_else(sub).ok_or(Rejection::Claims(
                "token has no non-empty 'sub' claim (the pinned subject_claim is absent or blank, \
                 so no IMMUTABLE identifier is available); refusing to derive identity from a \
                 mutable claim like preferred_username/upn/email or fall back to another claim: \
                 this IdP is not OIDC Core 1.0 compliant (sub is a REQUIRED, non-empty claim)",
            ))?,
            SubjectClaim::Oid => non_empty_claim(claims.string("oid")).ok_or(Rejection::Claims(
                "token has no non-empty 'oid' claim (the pinned subject_claim is absent or blank); \
                 refusing to fall back to 'sub' or derive identity from a mutable claim like \
                 preferred_username/upn/email (for Entra ID browser logins, add 'profile' to \
                 scopes so the ID token carries 'oid')",
            ))?,
        };
        let name = ["name", "preferred_username", "upn", "email"]
            .into_iter()
            .find_map(|k| non_empty_claim(claims.string(k)))
            .map(|value| String::from(&*value));
        // Subjects are unique only inside their verified issuer. Base64url keeps the issuer's URL separators out of
        // the subject path; its alphabet excludes ':' so the issuer/subject boundary is unambiguous.
        let mut id = String::with_capacity(
            PRINCIPAL_PREFIX.len() + self.issuer_namespace.len() + 1 + subject.len(),
        );
        id.push_str(PRINCIPAL_PREFIX);
        id.push_str(&self.issuer_namespace);
        id.push(':');
        id.push_str(&subject);
        Ok(Identity {
            subject: id,
            name,
            groups,
            expires_at: u64::try_from(exp).unwrap_or(0),
            // The token names exactly one audience and check_audience proved it is the configured one.
            audience: single_audience.then(|| Arc::clone(&self.audience)),
            unreadable_groups,
        })
    }

    /// The `aud` rule: a string equal to the configured audience or a list of strings containing it. An ID token
    /// can list only the configured client ID. `Ok(true)` for a string or a list of one, `Ok(false)` for a longer list.
    fn check_audience(&self, claims: &impl Claims) -> Result<bool, Rejection> {
        let trusted = self.audience.as_ref();
        let (listed, non_string_member, single) = if let Some(aud) = claims.string("aud") {
            (&*aud == trusted, false, true)
        } else {
            let (mut strings_only, mut trusted_present, mut untrusted_extra) = (true, false, false);
            let mut count = 0_usize;
            let list = claims.strings("aud", &mut |aud| {
                count += 1;
                strings_only &= aud.is_some();
                trusted_present |= aud == Some(trusted);
                untrusted_extra |= aud != Some(trusted);
            });
            let listed =
                list && strings_only && trusted_present && !(self.id_token && untrusted_extra);
            (listed, list && !strings_only, count == 1)
        };
        if !listed {
            return Err(Rejection::Claims(if non_string_member {
                "token 'aud' array contains a non-string member"
            } else if self.id_token {
                "ID token 'aud' must contain only the configured client ID"
            } else {
                "token audience does not contain the configured audience"
            }));
        }
        if self.id_token && claims.has("azp") && claims.string("azp").as_deref() != Some(trusted) {
            return Err(Rejection::Claims(
                "ID token 'azp' must match the configured client ID",
            ));
        }
        Ok(single)
    }
}

/// Strip the optional `application/` media-type prefix from a JOSE `typ` parameter (RFC 7515 §4.1.9).
fn strip_application_media_prefix(typ: &str) -> &str {
    let trimmed = typ.trim();
    // `get`, not indexing: byte 12 of an untrusted `typ` need not be a char boundary.
    match (trimmed.get(..12), trimmed.get(12..)) {
        (Some(prefix), Some(rest)) if prefix.eq_ignore_ascii_case("application/") => rest,
        _ => trimmed,
    }
}

/// Detect the Entra groups-overage markers. Present means the token deliberately omitted the groups claim.
fn is_groups_overage(claims: &impl Claims) -> bool {
    claims.object_has("_claim_names", "groups") || claims.is_true("hasgroups")
}

/// The identity anchor must not be empty or whitespace-only.
fn non_empty_claim(value: Option<Text<'_>>) -> Option<Text<'_>> {
    value.filter(|value| !value.trim().is_empty())
}

/// Convert only verified identity facts to ordinary output strings. Non-string array members
/// are ignored and reported, as before; a missing claim differs from a present wrong type.
fn string_list(claims: &impl Claims, key: &str) -> (Vec<String>, bool) {
    if !claims.has(key) {
        return (Vec::new(), false);
    }
    if let Some(value) = claims.string(key) {
        return (vec![String::from(&*value)], false);
    }
    let (mut out, mut unreadable) = (Vec::new(), false);
    let list = claims.strings(key, &mut |item| match item {
        Some(value) => out.push(value.to_owned()),
        None => unreadable = true,
    });
    (out, unreadable || !list)
}

#[cfg(test)]
mod tests {
    use super::is_groups_overage;
    use crate::credential_json::Fields;

    fn assert_groups_overage(metadata: &str, expected: bool) {
        let value: sonic_rs::Value = sonic_rs::from_str(metadata).expect("test JSON");
        let mut decoded = vec![0; metadata.len()];
        let fields = Fields::read_jwt(metadata.as_bytes(), &mut decoded).expect("test JSON");
        assert_eq!(is_groups_overage(&fields), expected, "borrowed: {metadata}");
        assert_eq!(is_groups_overage(&value), expected, "Value: {metadata}");
    }

    #[test]
    fn only_distributed_groups_are_group_overage() {
        assert_groups_overage(
            r#"{"_claim_names":{"address":"source"},"_claim_sources":{"source":{}}}"#,
            false,
        );
        assert_groups_overage(r#"{"_claim_names":{},"_claim_sources":null}"#, false);
        assert_groups_overage(r#"{"_claim_names":{"groups":"source"}}"#, true);
        assert_groups_overage(r#"{"_claim_names":{"groups":null}}"#, true);
    }

    #[test]
    fn only_boolean_true_hasgroups_is_group_overage() {
        assert_groups_overage(r#"{"hasgroups": true }"#, true);
        for metadata in [
            r#"{"hasgroups":false}"#,
            r#"{"hasgroups":null}"#,
            r#"{"hasgroups":"true"}"#,
            r#"{"hasgroups":1}"#,
            r#"{"hasgroups":[true]}"#,
            r#"{"hasgroups":{}}"#,
        ] {
            assert_groups_overage(metadata, false);
        }
    }

    #[test]
    fn jwt_group_marker_uses_the_last_top_level_member() {
        let metadata = br#"{"hasgroups":false,"hasgroups":true}"#;
        let mut decoded = [0; 64];
        let fields = Fields::read_jwt(metadata, &mut decoded).expect("test JWT claims");
        assert!(is_groups_overage(&fields));
    }
}
