// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWT parsing and **signature verification** through the host (`Host::verify`, IF §5.1): the plugin carries no
//! crypto of its own. It accepts the two algorithms OIDC identity providers actually sign ID and access tokens
//! with: `RS256` (RSA-PKCS1-SHA256) and `ES256` (ECDSA P-256 SHA-256).
//!
//! The decoded payload and signature are wiped when they drop: with the header they re-encode to the token.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::host::{Key, Sig};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};
use zeroize::Zeroizing;

use crate::io::Crypto;
use crate::jwks::{Jwk, Material};

/// RS256, the first algorithm this verifier accepts. Named once so the match arms and the words cannot drift.
pub(crate) const ALG_RS256: &str = "RS256";
/// ES256 (ECDSA P-256 / SHA-256), the other.
pub(crate) const ALG_ES256: &str = "ES256";

/// The decoded JOSE header: the fields that select verification.
#[derive(Debug)]
pub(crate) struct Header {
    /// The signature algorithm. Only `RS256` and `ES256` verify: `none` (unsigned) and HMAC (`HS*`, a symmetric
    /// key never taken from a JWKS) are refused, closing the "alg: none" and RS256-to-HS256 confusion attacks.
    pub alg: String,
    /// The key id selecting which JWKS key signed this token.
    pub kid: Option<String>,
    /// RFC 7515 §4.1.11 `crit`: header parameters the producer marks critical. This verifier implements none, so a
    /// non-empty `crit` is a refusal.
    pub crit: Vec<String>,
}

/// The pieces of a compact JWS the signature check needs: the header, the decoded signature and the signing
/// input (`header.payload`) the signature covers.
pub(crate) struct Parts<'a> {
    /// The decoded JOSE header.
    pub header: Header,
    /// The decoded signature. Wiped on drop.
    pub signature: Zeroizing<Vec<u8>>,
    /// `header_b64 + "." + payload_b64`: exactly the bytes the signature is computed over, borrowed from the token.
    pub signing_input: &'a str,
}

/// Decode base64url into a wiped buffer sized once, so no partial copy of a credential is left in a reallocated
/// block and none survives a late error.
pub(crate) fn decode_wiped(encoded: &str) -> Result<Zeroizing<Vec<u8>>, base64::DecodeSliceError> {
    let mut bytes = Zeroizing::new(vec![0u8; encoded.len()]);
    let len = URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes)?;
    bytes.truncate(len);
    Ok(bytes)
}

/// The decoded PAYLOAD of what reads as a compact JWS (exactly three dot-separated segments, the second base64url),
/// the header left undecoded: what issuer routing reads before anything else. `None` for anything else (not this
/// plugin's credential shape).
pub(crate) fn payload(token: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut it = token.split('.');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(_), Some(p), Some(_), None) => decode_wiped(p).ok(),
        _ => None,
    }
}

/// Split a compact JWT into its verifying pieces: the header (decoded enough to select verification) and the
/// signature. The payload segment is not decoded here ([`payload`] did, for routing). Does NOT verify.
///
/// # Errors
/// Static text naming what is malformed, never any of the token.
pub(crate) fn split_signed(token: &str) -> Result<Parts<'_>, &'static str> {
    let mut it = token.split('.');
    let (h, s) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(_), Some(s), None) => (h, s),
        _ => return Err("malformed JWT: expected three dot-separated segments"),
    };
    let header_bytes = decode_wiped(h).map_err(|_| "malformed JWT: header is not base64url")?;
    let header = header(&header_bytes)?;
    let signature = decode_wiped(s).map_err(|_| "malformed JWT: signature is not base64url")?;
    // The signing input ends where the signature segment starts: `s` is the last segment.
    let signing_input = &token[..token.len() - s.len() - 1];
    Ok(Parts {
        header,
        signature,
        signing_input,
    })
}

/// The header object out of its decoded bytes.
fn header(bytes: &[u8]) -> Result<Header, &'static str> {
    let value: Value = sonic_rs::from_slice(bytes).map_err(|_| "malformed JWT header: not JSON")?;
    if !value.is_object() {
        return Err("malformed JWT header: it is not a JSON object (RFC 7515 §4)");
    }
    let Some(alg) = value.get("alg").and_then(|a| a.as_str()) else {
        return Err("malformed JWT header: no string `alg`");
    };
    let kid = match value.get("kid") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => Some(
            v.as_str()
                .ok_or("malformed JWT header: `kid` is not a string")?
                .to_owned(),
        ),
    };
    let mut crit = Vec::new();
    match value.get("crit") {
        None => {}
        Some(v) if v.is_null() => {}
        Some(v) => {
            let list = v
                .as_array()
                .ok_or("malformed JWT header: `crit` is not a list")?;
            for name in list.iter() {
                crit.push(
                    name.as_str()
                        .ok_or("malformed JWT header: `crit` holds a non-string")?
                        .to_owned(),
                );
            }
        }
    }
    Ok(Header {
        alg: alg.to_owned(),
        kid,
        crit,
    })
}

/// Why a key cannot verify a token: what [`verify_signature`] found before any crypto ran. The words are built
/// only for the one refusal that is logged.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Why {
    /// The header names critical extensions (RFC 7515 §4.1.11).
    Crit,
    /// The key is encryption-only.
    EncryptionOnly,
    /// The key is for another alg than the token's.
    KeyAlg,
    /// The key's `key_ops` does not name `verify`.
    KeyOps,
    /// The token's `alg` needs another key type.
    Kty,
    /// ES256 needs P-256.
    Curve,
    /// The key material was unusable.
    Material(&'static str),
    /// The signature does not verify.
    Signature,
    /// The token's alg is not one this verifier accepts.
    Alg,
}

impl Why {
    /// The words a log line gives it (nothing of the token or the key).
    pub(crate) fn words(&self) -> &'static str {
        match self {
            Why::Crit => "the header names critical extensions this verifier does not implement",
            Why::EncryptionOnly => "the key is for encryption, not signatures",
            Why::KeyAlg => "the key is for another algorithm than the token's",
            Why::KeyOps => "the key's key_ops does not name verify",
            Why::Kty => "the key type does not fit the token's algorithm",
            Why::Curve => "an ES256 token needs a P-256 key",
            Why::Material(why) => *why,
            Why::Signature => "the signature does not verify",
            Why::Alg => "the token's algorithm is not RS256 or ES256",
        }
    }
}

/// The outcome of one key against one token.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    /// The signature verifies under this key.
    Valid,
    /// It does not (or the key cannot apply), and why.
    Invalid(Why),
}

/// Verify the JWS signature of `parts` against the JWKS key `key`, enforcing that the token's `alg` matches the key
/// type (RS256 with RSA, ES256 with EC): the alg-confusion guard. A host crypto failure is the caller's to `?`.
///
/// # Errors
/// The host's crypto failure as a `Fail` (a self-test failure is FAILED, an unsupported algorithm REFUSED).
pub(crate) fn verify_signature<C: Crypto + ?Sized>(
    crypto: &C,
    parts: &Parts<'_>,
    key: &Jwk,
) -> Result<Checked, Fail> {
    if !parts.header.crit.is_empty() {
        return Ok(Checked::Invalid(Why::Crit));
    }
    if key.key_use.as_deref() == Some("enc") {
        return Ok(Checked::Invalid(Why::EncryptionOnly));
    }
    let alg = parts.header.alg.as_str();
    let accepted = alg == ALG_RS256 || alg == ALG_ES256;
    if let Some(key_alg) = key.alg.as_deref().filter(|_| accepted) {
        if key_alg != alg {
            return Ok(Checked::Invalid(Why::KeyAlg));
        }
    }
    if accepted
        && key
            .key_ops
            .as_ref()
            .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
    {
        return Ok(Checked::Invalid(Why::KeyOps));
    }
    let message = parts.signing_input.as_bytes();
    let signature: &[u8] = &parts.signature;
    let valid = if alg == ALG_RS256 {
        if key.kty != "RSA" {
            return Ok(Checked::Invalid(Why::Kty));
        }
        let Material::Rsa { n, e } = &key.material else {
            return Ok(Checked::Invalid(material_why(&key.material)));
        };
        crypto.check_signature(Sig::Rs256, Key::Rsa { n, e }, message, signature)?
    } else if alg == ALG_ES256 {
        if key.kty != "EC" {
            return Ok(Checked::Invalid(Why::Kty));
        }
        if key.crv.as_deref() != Some("P-256") {
            return Ok(Checked::Invalid(Why::Curve));
        }
        let Material::Ec { point } = &key.material else {
            return Ok(Checked::Invalid(material_why(&key.material)));
        };
        crypto.check_signature(Sig::Es256, Key::EcPoint(point), message, signature)?
    } else {
        return Ok(Checked::Invalid(Why::Alg));
    };
    Ok(if valid {
        Checked::Valid
    } else {
        Checked::Invalid(Why::Signature)
    })
}

/// Why a key's material cannot verify.
fn material_why(material: &Material) -> Why {
    match material {
        Material::Unusable(why) => Why::Material(*why),
        Material::Rsa { .. } | Material::Ec { .. } => {
            Why::Material("the key material is not the kind its type names")
        }
    }
}
