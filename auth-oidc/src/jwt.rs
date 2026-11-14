// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWT parsing + **signature verification** over `ring` (the workspace's single, already-vendored
//! crypto backend, so no new crypto dependency). Supports the two algorithms OIDC identity
//! providers actually sign ID/access tokens with: `RS256` (RSA-PKCS1-SHA256) and `ES256`
//! (ECDSA-P256-SHA256). This module is pure: it verifies a token against an already-fetched key and
//! returns the decoded claims, or a precise error.

use crate::jwks::{Jwk, KeyMaterial};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde::Deserialize;

/// The two JWS algorithms this verifier accepts — the ones OIDC IdPs actually sign ID/access tokens
/// with. Named once here so the match arms and the error text can't drift apart.
pub(crate) const ALG_RS256: &str = "RS256";
/// ES256 (ECDSA P-256 / SHA-256), the other accepted algorithm.
pub(crate) const ALG_ES256: &str = "ES256";

/// The decoded JWT header — the fields that select verification.
#[derive(Debug, Deserialize)]
pub struct Header {
    /// Signature algorithm. Only `RS256` and `ES256` are accepted; `none` (unsigned) and HMAC
    /// (`HS*` — a symmetric key we must never accept from a JWKS) are REJECTED, closing the classic
    /// "alg: none" and "RS256→HS256 key-confusion" JWT attacks.
    pub alg: String,
    /// Key id selecting which JWKS key signed this token. Absent ⇒ the key set's single usable
    /// signing key for `alg`, if there is exactly one ([`crate::jwks::JwkSet::select`]).
    #[serde(default)]
    pub kid: Option<String>,
    /// RFC 7515 §4.1.11 `crit`: header parameters the producer marks as critical — a verifier that
    /// does not understand every one of them MUST reject the token. This verifier implements NO
    /// critical extensions, so a non-empty `crit` is always a rejection (see [`verify_signature`]).
    #[serde(default)]
    pub crit: Option<Vec<String>>,
}

/// The three base64url segments of a compact JWS, plus the signing input (`header.payload`) the
/// signature covers. Produced by [`split`], consumed by [`verify_signature`].
pub struct Parts<'a> {
    /// The decoded JOSE header.
    pub header: Header,
    /// The raw decoded payload bytes (the claims JSON) — decoded once here, deserialized by the caller.
    pub payload: Vec<u8>,
    /// The decoded signature bytes.
    pub signature: Vec<u8>,
    /// `header_b64 + "." + payload_b64` — exactly the bytes the signature is computed over. Borrowed
    /// from the original token string.
    pub signing_input: &'a str,
}

impl Drop for Parts<'_> {
    /// The decoded payload and signature are wiped: with the header they re-encode to the token.
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.payload);
        zeroize::Zeroize::zeroize(&mut self.signature);
    }
}

/// The decoded PAYLOAD of what reads as a compact JWS (exactly three dot-separated segments, the
/// second base64url), the header left undecoded: what issuer routing reads before anything else.
/// `None` for anything else (not this module's credential shape).
pub fn payload(token: &str) -> Option<Vec<u8>> {
    let mut it = token.split('.');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(_), Some(p), Some(_), None) => decode_wiped(p)
            .ok()
            .map(|mut bytes| std::mem::take(&mut *bytes)),
        _ => None,
    }
}

/// Whether `token` may be a compact JWS: it has at least two `.` (a compact JWS has exactly
/// two, as [`payload`] and [`split`] require before decoding anything). Read from both ends, so a
/// token is not scanned whole.
pub fn may_be_compact(token: &str) -> bool {
    matches!((token.find('.'), token.rfind('.')), (Some(first), Some(last)) if first != last)
}

/// Decode into a preallocated wiped buffer, including on a late base64 error. The encoded
/// length bounds the decoded length, so decoding never reallocates a partial credential.
pub(crate) fn decode_wiped(
    encoded: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, base64::DecodeSliceError> {
    let mut bytes = zeroize::Zeroizing::new(vec![0; encoded.len()]);
    let len = URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes)?;
    bytes.truncate(len);
    Ok(bytes)
}

/// Split and base64url-decode a compact JWT (`header.payload.signature`), decoding the header enough
/// to select verification. Does NOT verify — that is [`verify_signature`]. Rejects a token that
/// isn't exactly three segments.
#[cfg(test)]
pub fn split(token: &str) -> Result<Parts<'_>, String> {
    split_with(token, true)
}

/// [`split`] for a token whose payload the caller has already decoded ([`payload`]): the header
/// and signature are decoded and checked exactly as there, the payload segment is not decoded a
/// second time, and [`Parts::payload`] is left empty.
pub fn split_signed(token: &str) -> Result<Parts<'_>, String> {
    split_with(token, false)
}

fn split_with(token: &str, decode_payload: bool) -> Result<Parts<'_>, String> {
    let mut it = token.split('.');
    let (h, p, s) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err("malformed JWT: expected three dot-separated segments".to_string()),
    };
    let header_bytes =
        decode_wiped(h).map_err(|_| "malformed JWT: header is not base64url".to_string())?;
    if !crate::is_json_object(&header_bytes) {
        return Err("malformed JWT header: it is not a JSON object (RFC 7515 §4)".to_string());
    }
    let header: Header = serde_json::from_slice(&header_bytes).map_err(
        busbar_contract::abi::sdk::auth_kit::json_error("malformed JWT header"),
    )?;
    let mut payload = if decode_payload {
        decode_wiped(p).map_err(|_| "malformed JWT: payload is not base64url".to_string())?
    } else {
        zeroize::Zeroizing::new(Vec::new())
    };
    let mut signature =
        decode_wiped(s).map_err(|_| "malformed JWT: signature is not base64url".to_string())?;

    // The signing input ends where the signature segment starts: `s` is the last segment.
    let signing_input = &token[..token.len() - s.len() - 1];
    Ok(Parts {
        header,
        payload: std::mem::take(&mut *payload),
        signature: std::mem::take(&mut *signature),
        signing_input,
    })
}

/// Verify the JWS signature of `parts` against the JWKS key `key`, enforcing that the token's `alg`
/// matches the key type (RS256 with RSA, ES256 with EC), the alg-confusion guard. Returns `Ok(())`
/// on a valid signature and a precise `Err` otherwise.
pub fn verify_signature(parts: &Parts, key: &Jwk) -> Result<(), String> {
    if let Some(crit) = &parts.header.crit {
        if !crit.is_empty() {
            let named: Vec<String> = crit.iter().map(|c| crate::untrusted(c)).collect();
            return Err(format!(
                "JWT header names critical extension(s) [{}] (RFC 7515 §4.1.11) that this \
                 verifier does not implement; refusing to process the token",
                named.join(", ")
            ));
        }
    }

    if key.key_use.as_deref() == Some("enc") {
        return Err(
            "JWKS key has \"use\": \"enc\" (encryption-only) and must not verify signatures"
                .to_string(),
        );
    }
    let alg = parts.header.alg.as_str();

    let accepted = alg == ALG_RS256 || alg == ALG_ES256;
    if let Some(key_alg) = key.alg.as_deref().filter(|_| accepted) {
        if key_alg != alg {
            return Err(format!(
                "JWKS key is for alg {} but the token is signed {} (RFC 7517 §4.4); it must not \
                 verify this token",
                crate::untrusted(key_alg),
                crate::untrusted(alg)
            ));
        }
    }

    if accepted
        && key
            .key_ops
            .as_ref()
            .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Err(
            "JWKS key's key_ops does not name \"verify\" (RFC 7517 §4.3); it must not verify \
             signatures"
                .to_string(),
        );
    }
    if alg == ALG_RS256 {
        if key.kty != "RSA" {
            return Err(format!(
                "token alg {ALG_RS256} but JWKS key kty is {} (alg/key-type mismatch)",
                crate::untrusted(&key.kty)
            ));
        }

        let (n, e) = match key.material() {
            KeyMaterial::Rsa { n, e } => (n, e),
            KeyMaterial::Unusable(msg) => return Err(msg.clone()),
            KeyMaterial::Ec { .. } => {
                return Err("JWKS key material does not match its kty".to_string());
            }
        };
        let pubkey = ring::signature::RsaPublicKeyComponents { n, e };
        pubkey
            .verify(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                parts.signing_input.as_bytes(),
                &parts.signature,
            )
            .map_err(|_| "JWT signature verification failed".to_string())
    } else if alg == ALG_ES256 {
        if key.kty != "EC" {
            return Err(format!(
                "token alg {ALG_ES256} but JWKS key kty is {} (alg/key-type mismatch)",
                crate::untrusted(&key.kty)
            ));
        }
        if key.crv.as_deref() != Some("P-256") {
            return Err(format!(
                "{ALG_ES256} requires curve P-256, JWKS key has crv {}",
                key.crv
                    .as_deref()
                    .map_or("(none)".to_string(), crate::untrusted)
            ));
        }

        let point = match key.material() {
            KeyMaterial::Ec { point } => point,
            KeyMaterial::Unusable(msg) => return Err(msg.clone()),
            KeyMaterial::Rsa { .. } => {
                return Err("JWKS key material does not match its kty".to_string());
            }
        };
        let pubkey = ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            point,
        );
        pubkey
            .verify(parts.signing_input.as_bytes(), &parts.signature)
            .map_err(|_| "JWT signature verification failed".to_string())
    } else {
        Err(format!(
            "unsupported/forbidden JWT alg '{}': only {ALG_RS256} and {ALG_ES256} are accepted",
            crate::untrusted(alg)
        ))
    }
}

#[cfg(test)]
#[path = "tests/jwt_tests.rs"]
mod tests;
