// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The one sanctioned cold module: the words of an answer that is already a refusal or an error,
//! and the rare sweeps of held state, kept out of line and out of the request-path marker. Every fn
//! here is `#[cold]` and holds no loop; the request path calls into it.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, VecDeque};
use std::fmt::Display;
use std::hash::BuildHasher;
use std::time::Duration;

use busbar_contract::abi::sdk::conn::ConnFailure;

use crate::jwt::{Why, ALG_ES256, ALG_RS256};

/// Keep the entries of `map` that `keep` answers true for: the sweep of a held-answer map, run
/// only when a short answer is kept or re-called.
#[cold]
#[inline(never)]
pub(crate) fn retain_where<K, V, S: BuildHasher>(
    map: &mut HashMap<K, V, S>,
    keep: impl FnMut(&K, &mut V) -> bool,
) {
    map.retain(keep);
}

/// The cache's keys by insertion sequence, oldest first.
pub(crate) type InsertionOrder = VecDeque<(u64, [u8; 32])>;
/// The cache's keys by expiry, soonest first.
pub(crate) type ExpiryOrder = BinaryHeap<Reverse<(i64, u64, [u8; 32])>>;

/// The two eviction orders of the verdict cache, rebuilt from its entries alone: by insertion, and
/// by expiry.
#[cold]
#[inline(never)]
pub(crate) fn orders<E, S: BuildHasher>(
    entries: &HashMap<[u8; 32], E, S>,
    inserted: impl Fn(&E) -> u64,
    expires_at: impl Fn(&E) -> i64,
) -> (InsertionOrder, ExpiryOrder) {
    let order: BTreeSet<(u64, [u8; 32])> = entries.iter().map(|(k, e)| (inserted(e), *k)).collect();
    let expiry = entries
        .iter()
        .map(|(k, e)| Reverse((expires_at(e), inserted(e), *k)))
        .collect();
    (order.into_iter().collect(), expiry)
}

/// Any displayable value as an owned text.
#[cold]
#[inline(never)]
pub(crate) fn text_of(value: &impl Display) -> String {
    value.to_string()
}

// ---- the key cache -------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn no_jwks_yet(url: &str) -> String {
    format!(
        "no JWKS has been fetched from {} yet (the last fetch attempt failed and the \
         refetch rate limit is holding off the next one); cannot verify any token",
        shown(url)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn latest_fetch_failed(kid: &str, url: &str) -> String {
    format!(
        "no cached JWKS key matches the token's kid '{}' and the latest fetch of the key \
         set from {} failed, so the token cannot be judged",
        crate::untrusted(kid),
        shown(url)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn token_has_no_kid() -> String {
    text_of(&"the token has no kid and the JWKS does not select exactly one usable signing key")
}

#[cold]
#[inline(never)]
pub(crate) fn unknown_kid(kid: &str) -> String {
    format!(
        "no JWKS key matches the token's kid '{}' (a rotation refetch is bounded by \
         jwks_min_refetch_secs, so the key set may not have been refetched for this token); the \
         signing key is unknown to the provider's key set",
        crate::untrusted(kid)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn past_ceiling(url: &str, max_stale: Duration) -> String {
    format!(
        "cached JWKS from {} is past the absolute staleness ceiling ({max_stale:?}) while every \
         refetch attempt is failing or rate-limited; refusing to verify against a key set \
         the provider may have rotated out because it was compromised",
        shown(url)
    )
}

// ---- discovery -----------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn discovery_fetch_failed(url: &str, why: &str) -> String {
    format!(
        "OIDC discovery fetch failed ({}): {why}; configure the required endpoints explicitly",
        shown(url)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn discovery_no_jwks_uri(url: &str) -> String {
    format!(
        "OIDC discovery document names no jwks_uri ({}); configure jwks_url explicitly",
        shown(url)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn discovery_issuer_mismatch(other: &str, configured: &str, url: &str) -> String {
    format!(
        "OIDC discovery document's issuer '{}' does not match the configured issuer '{configured}' \
         ({}); refusing to trust its endpoints",
        crate::untrusted(other),
        shown(url)
    )
}

#[cold]
#[inline(never)]
pub(crate) fn discovery_no_issuer(url: &str) -> String {
    format!(
        "OIDC discovery document has no 'issuer' ({}); refusing to trust its endpoints",
        shown(url)
    )
}

// ---- the door ------------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn cannot_wait(e: &ConnFailure) -> String {
    format!("oidc: cannot wait for the fetch another call is making: {e}")
}

#[cold]
#[inline(never)]
pub(crate) fn idp_unavailable() -> String {
    text_of(&"the identity provider is unavailable")
}

// ---- the IdP's destinations and replies ----------------------------------------------------

/// THE REFUSAL'S WORDS: the fixed prefix, the URL's host and the rule. Never the URL's path or query
/// (a discovered URL is remote input, and a URL may carry a tenant or a token in either).
#[cold]
#[inline(never)]
pub fn refusal(host: &str, rule: &str) -> String {
    format!(
        "{}: host '{}' {rule}",
        crate::fetch::REFUSED,
        crate::untrusted(host)
    )
}

/// The host `url` names, as the URL client reads it (brackets kept on an IPv6 literal); `?` when it
/// names none.
#[cold]
#[inline(never)]
pub fn host_of(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(u) => u.host_str().map_or_else(|| "?".to_string(), str::to_string),
        Err(_) => "?".to_string(),
    }
}

/// `url` as an error or a log line names it: userinfo removed, then the existing untrusted-string
/// display policy escapes and caps it.
#[cold]
#[inline(never)]
pub fn shown(url: &str) -> String {
    let scrubbed = match url::Url::parse(url) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Ok(_) => url.to_string(),

        Err(_) => match url.split_once("://") {
            Some((scheme, rest)) => {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                match rest[..end].rfind('@') {
                    Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
                    None => url.to_string(),
                }
            }
            None => url.to_string(),
        },
    };
    crate::untrusted(&scrubbed)
}

/// A request to `url` that got no answer: a fixed prefix, then why.
#[cold]
#[inline(never)]
pub fn failed(url: &str, why: impl Display) -> String {
    format!("request to {} failed: {why}", shown(url))
}

/// The text for a non-2xx `status` from `url`.
#[cold]
#[inline(never)]
pub(crate) fn refused_status(url: &str, status: u16) -> String {
    let code =
        http::StatusCode::from_u16(status).map_or_else(|_| status.to_string(), |s| s.to_string());
    format!("{} returned HTTP {code}", shown(url))
}

/// The text for a `name` body past `cap` bytes.
#[cold]
#[inline(never)]
pub(crate) fn over_cap(name: &str, url: &str, cap: usize) -> String {
    format!("{} {name} body exceeds the {cap}-byte cap", shown(url))
}

/// The text for a `name` body that is not UTF-8.
#[cold]
#[inline(never)]
pub(crate) fn not_utf8(name: &str, url: &str) -> String {
    format!("{} {name} body is not UTF-8", shown(url))
}

// ---- the key set ---------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn ec_coordinates() -> String {
    text_of(&"JWKS key EC coordinates x and y must each be 32 bytes for P-256")
}

#[cold]
#[inline(never)]
pub(crate) fn unsupported_kty(kty: &str) -> String {
    format!("JWKS key has unsupported kty {}", crate::untrusted(kty))
}

#[cold]
#[inline(never)]
pub(crate) fn jwk_missing(what: &str) -> String {
    format!("JWKS key missing {what}")
}

#[cold]
#[inline(never)]
pub(crate) fn jwk_not_base64(what: &str) -> String {
    format!("JWKS key {what} is not base64url")
}

#[cold]
#[inline(never)]
pub(crate) fn jwks_not_object() -> String {
    text_of(&"invalid JWKS document: it is not a JSON object (RFC 7517 §5)")
}

#[cold]
#[inline(never)]
pub(crate) fn jwks_no_usable_keys(entries: usize) -> String {
    format!(
        "JWKS document contains no keys this verifier can use (all {entries} entries were \
         skipped); refusing to replace the cached key set with an empty one"
    )
}

// ---- the token -----------------------------------------------------------------------------

/// The words of a refused token's finding.
#[cold]
#[inline(never)]
pub(crate) fn why_words(why: &Why<'_>) -> String {
    match why {
        Why::Crit(crit) => {
            let named: Vec<String> = crit.iter().map(|c| crate::untrusted(c)).collect();
            format!(
                "JWT header names critical extension(s) [{}] (RFC 7515 §4.1.11) that this \
                 verifier does not implement; refusing to process the token",
                named.join(", ")
            )
        }
        Why::EncryptionOnly => text_of(
            &"JWKS key has \"use\": \"enc\" (encryption-only) and must not verify signatures",
        ),
        Why::KeyAlg { key, token } => format!(
            "JWKS key is for alg {} but the token is signed {} (RFC 7517 §4.4); it must not \
             verify this token",
            crate::untrusted(key),
            crate::untrusted(token)
        ),
        Why::KeyOps => text_of(
            &"JWKS key's key_ops does not name \"verify\" (RFC 7517 §4.3); it must not verify \
              signatures",
        ),
        Why::Kty { alg, kty } => format!(
            "token alg {alg} but JWKS key kty is {} (alg/key-type mismatch)",
            crate::untrusted(kty)
        ),
        Why::Curve(crv) => format!(
            "{ALG_ES256} requires curve P-256, JWKS key has crv {}",
            crv.map_or_else(|| text_of(&"(none)"), crate::untrusted)
        ),
        Why::Material(msg) => text_of(msg),
        Why::MaterialKind => text_of(&"JWKS key material does not match its kty"),
        Why::Signature => text_of(&"JWT signature verification failed"),
        Why::Alg(alg) => format!(
            "unsupported/forbidden JWT alg '{}': only {ALG_RS256} and {ALG_ES256} are accepted",
            crate::untrusted(alg)
        ),
    }
}

// ---- the settings --------------------------------------------------------------------------

#[cold]
#[inline(never)]
pub(crate) fn settings_none() -> String {
    text_of(&"settings: none provided; the oidc plugin requires issuer and audience")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_blank_required(key: &str) -> String {
    format!("settings.{key}: is blank; it must name the token {key}")
}

#[cold]
#[inline(never)]
pub(crate) fn ca_cert_retired() -> String {
    text_of(
        &"settings.ca_cert_pem: BUSBAR-3415: retired: list the IdP's CA in busbar's \
          trust store (advanced.tls.destinations for the issuer's host and every host its \
          discovery document names, or advanced.tls.trust_anchors for a corporate root); \
          busbar --migrate-config moves it",
    )
}

#[cold]
#[inline(never)]
pub(crate) fn settings_blank_optional(key: &str) -> String {
    format!("settings.{key}: is blank; omit it or provide a non-blank value")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_scope_blank(at: usize) -> String {
    format!(
        "settings.scopes[{at}]: is blank; a scope-token is never empty (RFC 6749 §3.3), so \
         omit the entry"
    )
}

#[cold]
#[inline(never)]
pub(crate) fn settings_refetch_zero() -> String {
    text_of(&"settings.jwks_min_refetch_secs: must be greater than zero")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_padded(key: &str) -> String {
    format!("settings.{key}: has leading or trailing whitespace")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_bad_url(key: &str) -> String {
    format!("settings.{key}: must be a valid URL")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_forbidden_url_part(key: &str) -> String {
    format!("settings.{key}: contains a forbidden control character, query or fragment")
}

#[cold]
#[inline(never)]
pub(crate) fn settings_https_only(key: &str, exception: &str) -> String {
    format!("settings.{key}: must be an https URL (plain http only to a {exception} host)")
}

// ---- one-time copies and readings ----------------------------------------------------------

/// A credential holding a copy of `bytes`, wiped on drop.
#[cold]
#[inline(never)]
pub(crate) fn captured(bytes: &[u8]) -> busbar_contract::abi::sdk::cred::Cred {
    busbar_contract::abi::sdk::cred::Cred::captured(busbar_contract::secure::SecureVec::from(bytes))
}

/// A copy of `bytes` in a buffer wiped on drop.
#[cold]
#[inline(never)]
pub(crate) fn wiped_bytes(bytes: &[u8]) -> busbar_contract::secure::SecureVec {
    busbar_contract::secure::SecureVec::from(bytes)
}

/// A copy of `bytes` the host-credential holder wipes on drop and compares in constant time.
#[cold]
#[inline(never)]
pub(crate) fn held_bytes(bytes: &[u8]) -> busbar_contract::abi::sdk::cred::Held<Vec<u8>> {
    busbar_contract::abi::sdk::cred::Held::new(bytes.to_vec())
}

/// An owned copy of `bytes`.
#[cold]
#[inline(never)]
pub(crate) fn owned_bytes(bytes: &[u8]) -> Vec<u8> {
    bytes.to_vec()
}

/// The process's one `Instant`, read once: every later reading is the host's monotonic clock placed
/// on it ([`crate::fetch::instant_of`]).
#[cold]
#[inline(never)]
pub(crate) fn first_instant() -> std::time::Instant {
    std::time::Instant::now()
}

/// Report one refused IdP destination in the op's envelope at error (`id`, the declared
/// diagnostic): reached once per module per refusal, never per call.
#[cold]
#[inline(never)]
pub(crate) fn report_refusal<O: busbar_contract::abi::sdk::door::AbiOut>(
    out: &mut busbar_contract::abi::sdk::Out<'_, O>,
    id: u32,
    why: String,
) {
    out.diag(
        id,
        busbar_contract::abi::mechanism::call::SEVERITY_ERROR,
        why,
    );
}
