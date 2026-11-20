// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The full verification of one presented JWT: pure compute over the keys already fetched (IF §8.3 `verify`). Used
//! by the bearer path and, with the `client_id` verifier, by the browser login's `id_token`.
//!
//! A token that is not a JWT, or whose (unverified) `iss` is not this provider's issuer, is not ours
//! ([`Verdict::NotMine`], to the next auth in the chain); a JWT naming this provider's issuer is verified in full
//! and any failure of the token is a refusal. A key id the held key set does not name is [`Verdict::KeysStale`]:
//! core refreshes once and asks again; this module never refetches on its own.

use std::borrow::Cow;

use crate::credential_json::{text, Claims, Fields};
use busbar_plugin_abi::auth;
use busbar_plugin_abi::fail::{failed, Fail};
use busbar_plugin_abi::secure::SecureVec;

use crate::claims::{
    clock_or_fail_closed, untrusted, Identity, Rejection, Verifier, CLOCK_UNREADABLE,
};
use crate::io::Crypto;
use crate::jwks::JwkSet;
use crate::jwt::{self, Checked, ALG_ES256, ALG_RS256};

/// What the verification of one token comes to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Verified: the identity.
    Identity(Identity),
    /// Not this provider's credential, and the words a debug line gives it.
    NotMine(Cow<'static, str>),
    /// This provider's credential, and it fails: the refusal code (`BAD_CREDENTIAL` or `EXPIRED`) and the words a
    /// log line gives it.
    Rejected {
        /// The auth refusal code.
        code: u32,
        /// Why, for a log line (never a token).
        why: String,
    },
    /// The token names a key the held key set does not.
    KeysStale,
}

fn rejected(why: impl Into<String>) -> Verdict {
    Verdict::Rejected {
        code: auth::BAD_CREDENTIAL,
        why: why.into(),
    }
}

/// Judge `token` at `now_s` against `keys`, under `verifier`'s policy.
///
/// # Errors
/// FAILED `F_UNAVAILABLE` when the clock cannot be trusted or no key set has been fetched yet (an outage, never
/// a verdict on the token), and the host's crypto failure.
pub(crate) fn judge<C: Crypto + ?Sized>(
    crypto: &C,
    keys: Option<&JwkSet>,
    verifier: &Verifier,
    token: &str,
    now_s: u64,
) -> Result<Verdict, Fail> {
    let Some(payload) = jwt::payload(token) else {
        return Ok(Verdict::NotMine(Cow::Borrowed(
            "the bearer is not a JWT: not this provider's credential",
        )));
    };
    let mut decoded = SecureVec::zeroed(payload.len());
    let Ok(claims) = Fields::read(&payload, &mut decoded) else {
        return Ok(Verdict::NotMine(Cow::Borrowed(
            "the bearer's payload is not JSON: not this provider's credential",
        )));
    };
    match claims.string("iss").as_deref() {
        Some(iss) if iss == verifier.issuer() => {}
        Some(other) => {
            return Ok(Verdict::NotMine(Cow::Owned(format!(
                "the token names issuer '{}', which is not this provider's",
                untrusted(other)
            ))))
        }
        None => {
            return Ok(Verdict::NotMine(Cow::Borrowed(
                "the token names no issuer: not this provider's credential",
            )))
        }
    }
    let now = clock_or_fail_closed(i64::try_from(now_s).unwrap_or(i64::MAX));
    if now == i64::MAX {
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            CLOCK_UNREADABLE,
        ));
    }
    let parts = match jwt::split_signed(token) {
        Ok(parts) => parts,
        Err(why) => return Ok(rejected(format!("the token is malformed: {why}"))),
    };
    let Some(keys) = keys else {
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the provider's key set has not been fetched yet; the token cannot be judged",
        ));
    };
    let alg = text(&parts.header.alg);
    if alg != ALG_RS256 && alg != ALG_ES256 {
        return Ok(rejected(format!(
            "the token's algorithm '{}' is not RS256 or ES256",
            untrusted(alg)
        )));
    }
    let kid = parts.header.kid.as_deref().map(text).unwrap_or_default();
    // What the last key tried made of the token: none tried is a key id the held set does not name.
    let mut checked = None;
    for key in keys.select(kid, alg) {
        checked = Some(jwt::verify_signature(crypto, &parts, key)?);
        if checked == Some(Checked::Valid) {
            break;
        }
    }
    match checked {
        None => return Ok(Verdict::KeysStale),
        Some(Checked::Invalid(why)) => {
            return Ok(rejected(format!(
                "no key in the key set verifies the token: {}",
                why.words()
            )))
        }
        Some(Checked::Valid) => {}
    }
    drop(parts);
    match verifier.validate(&claims, now) {
        Ok(identity) => Ok(Verdict::Identity(identity)),
        Err(Rejection::Expired) => Ok(Verdict::Rejected {
            code: auth::EXPIRED,
            why: String::from("the token has expired"),
        }),
        Err(other) => Ok(rejected(format!(
            "the token's claims do not validate: {}",
            other.words()
        ))),
    }
}
