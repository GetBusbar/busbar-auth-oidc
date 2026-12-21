// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Synchronous JWT verification over held JWKS keys (shared by bearer verify and login `id_token`).
//! Non-JWTs or other issuers return `NotMine`; unknown key IDs return `KeysStale` for core to refresh.

use std::borrow::Cow;
use std::ops::Deref;

use crate::credential_json::{text, Claims, Fields, Scratch, INLINE_JWT_SCRATCH};
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::typed::auth::Deny;

use crate::claims::{
    clock_or_fail_closed, untrusted, Identity, Rejection, Verifier, CLOCK_UNREADABLE,
};
use crate::io::Crypto;
use crate::jwks::JwkSet;
use crate::jwt::{self, Checked};

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Identity(Identity),
    NotMine(Cow<'static, str>),
    Rejected {
        code: Deny,
        /// Safe log reason (never includes token material).
        why: Cow<'static, str>,
    },
    KeysStale,
}

fn rejected(why: impl Into<Cow<'static, str>>) -> Verdict {
    Verdict::Rejected {
        code: Deny::BadCredential,
        why: why.into(),
    }
}

pub(crate) fn judge<C: Crypto + ?Sized>(
    crypto: &C,
    keys: Option<&JwkSet>,
    verifier: &Verifier,
    token: &str,
    now_s: u64,
) -> Result<Verdict, Fail> {
    judge_with(crypto, || keys, verifier, token, now_s)
}

/// Like [`judge`], but fetches keys lazily only after issuer routing and JOSE header validation pass.
pub(crate) fn judge_with<C: Crypto + ?Sized, K: Deref<Target = JwkSet>>(
    crypto: &C,
    keys: impl FnOnce() -> Option<K>,
    verifier: &Verifier,
    token: &str,
    now_s: u64,
) -> Result<Verdict, Fail> {
    if token.len() > jwt::MAX_JWT_BYTES {
        return Ok(Verdict::NotMine(Cow::Borrowed(
            "the bearer exceeds the supported JWT size: not this provider's credential",
        )));
    }
    let Some(payload) = jwt::payload(token) else {
        return Ok(Verdict::NotMine(Cow::Borrowed(
            "the bearer is not a JWT: not this provider's credential",
        )));
    };
    let mut decoded = Scratch::<INLINE_JWT_SCRATCH>::zeroed(payload.len());
    let Ok(claims) = Fields::read_jwt(&payload, decoded.as_mut_slice()) else {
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
    let alg = text(&parts.header.alg);
    if !crate::jwks::supports_alg(alg) {
        return Ok(rejected(format!(
            "the token's algorithm '{}' is not RS256 or ES256",
            untrusted(alg)
        )));
    }
    if parts.header.crit {
        return Ok(rejected(
            "the header names critical extensions this verifier does not implement",
        ));
    }
    let held = keys();
    let Some(keys) = held.as_deref() else {
        return Ok(Verdict::KeysStale);
    };
    let kid = parts.header.kid.as_deref().map(text);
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
    let header_typ = parts.header.typ.as_deref().map(text);
    let result = verifier.validate_with_typ(&claims, now, header_typ);
    drop(parts);
    match result {
        Ok(identity) => Ok(Verdict::Identity(identity)),
        Err(Rejection::Expired) => Ok(Verdict::Rejected {
            code: Deny::Expired,
            why: Cow::Borrowed("the token has expired"),
        }),
        Err(other) => Ok(rejected(format!(
            "the token's claims do not validate: {}",
            other.words()
        ))),
    }
}
