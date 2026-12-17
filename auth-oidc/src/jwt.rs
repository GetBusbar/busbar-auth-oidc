// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWT parsing and **signature verification** through the host (`Host::verify`, IF §5.1): the plugin carries no
//! crypto of its own. It accepts the two algorithms OIDC identity providers actually sign ID and access tokens
//! with: `RS256` (RSA-PKCS1-SHA256) and `ES256` (ECDSA P-256 SHA-256).
//!
//! The decoded payload and signature are wiped when they drop: with the header they re-encode to the token.

use crate::credential_json::{self, text, Claims, Fields, Scratch, Text};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Key, Sig};
use busbar_plugin_sdk::secure::SecureVec;

use crate::io::Crypto;
use crate::jwks::{Jwk, Material};

/// RS256, the first algorithm this verifier accepts. Named once so the match arms and the words cannot drift.
pub(crate) const ALG_RS256: &str = "RS256";
/// ES256 (ECDSA P-256 / SHA-256), the other.
pub(crate) const ALG_ES256: &str = "ES256";
/// Maximum accepted compact JWT size in bytes before any base64url or JSON decoding runs.
pub(crate) const MAX_JWT_BYTES: usize = 65_536;

/// The decoded JOSE header: the fields that select verification.
#[derive(Debug)]
pub(crate) struct Header {
    /// The signature algorithm. Only `RS256` and `ES256` verify: `none` (unsigned) and HMAC (`HS*`, a symmetric
    /// key never taken from a JWKS) are refused, closing the "alg: none" and RS256-to-HS256 confusion attacks.
    pub alg: SecureVec,
    /// The key id selecting which JWKS key signed this token.
    pub kid: Option<SecureVec>,
    /// RFC 7515 §4.1.9 `typ` (e.g. `at+jwt` per RFC 9068, or `id_token` / `id+jwt`).
    pub typ: Option<SecureVec>,
    /// RFC 7515 §4.1.11 `crit`: whether the producer marks any header parameter critical. This verifier implements
    /// none, so a non-empty `crit` is a refusal.
    pub crit: bool,
}

/// The pieces of a compact JWS the signature check needs: the header, the decoded signature and the signing
/// input (`header.payload`) the signature covers.
pub(crate) struct Parts<'a> {
    /// The decoded JOSE header.
    pub header: Header,
    /// The decoded signature. Wiped on drop.
    pub signature: SecureVec,
    /// `header_b64 + "." + payload_b64`: exactly the bytes the signature is computed over, borrowed from the token.
    pub signing_input: &'a str,
}

/// Decode base64url into a wiped buffer sized once, so no partial copy of a credential is left in a reallocated
/// block and none survives a late error.
pub(crate) fn decode_wiped(encoded: &str) -> Option<SecureVec> {
    // JWS segments are unpadded (RFC 7515 section 2); the sdk codec also reads a padded one, so refuse padding here.
    if encoded.contains('=') {
        return None;
    }
    busbar_plugin_sdk::codec::base64url_decode(encoded.as_bytes())
}

/// The decoded PAYLOAD of what reads as a compact JWS (exactly three dot-separated segments, the second base64url),
/// the header left undecoded: what issuer routing reads before anything else. `None` for anything else (not this
/// plugin's credential shape).
pub(crate) fn payload(token: &str) -> Option<SecureVec> {
    if token.len() > MAX_JWT_BYTES {
        return None;
    }
    let mut it = token.split('.');
    match (it.next(), it.next(), it.next(), it.next()) {
        (Some(_), Some(p), Some(_), None) => decode_wiped(p),
        _ => None,
    }
}

/// Split a compact JWT into its verifying pieces: the header (decoded enough to select verification) and the
/// signature. The payload segment is not decoded here ([`payload`] did, for routing). Does NOT verify.
///
/// # Errors
/// Static text naming what is malformed, never any of the token.
pub(crate) fn split_signed(token: &str) -> Result<Parts<'_>, &'static str> {
    if token.len() > MAX_JWT_BYTES {
        return Err("malformed JWT: exceeds maximum size");
    }
    let mut it = token.split('.');
    let (h, s) = match (it.next(), it.next(), it.next(), it.next()) {
        (Some(h), Some(_), Some(s), None) => (h, s),
        _ => return Err("malformed JWT: expected three dot-separated segments"),
    };
    let header_bytes = decode_wiped(h).ok_or("malformed JWT: header is not base64url")?;
    let header = header(&header_bytes)?;
    let signature = decode_wiped(s).ok_or("malformed JWT: signature is not base64url")?;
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
    let mut decoded = Scratch::<256>::zeroed(bytes.len());
    let value = Fields::read_jwt(bytes, decoded.as_mut_slice())
        .map_err(|_| "malformed JWT header: not JSON")?;
    if !value.is_object() {
        return Err("malformed JWT header: it is not a JSON object (RFC 7515 §4)");
    }
    let Some(alg) = value.string("alg").map(Text::into_wiped) else {
        return Err("malformed JWT header: no string `alg`");
    };
    let kid = match value.get("kid") {
        None => None,
        Some(v) if v.kind() == sonic_rs::JsonType::Null => None,
        Some(v) => Some(
            credential_json::string(v)
                .ok_or("malformed JWT header: `kid` is not a string")?
                .into_wiped(),
        ),
    };
    let typ = match value.get("typ") {
        None => None,
        Some(v) => credential_json::string(v).map(Text::into_wiped),
    };
    let (mut crit, mut strings) = (false, true);
    match value.get("crit") {
        None => {}
        Some(v) if v.kind() == sonic_rs::JsonType::Null => {}
        Some(v) => {
            let list = credential_json::each_string(v, &mut |name| {
                crit = true;
                strings &= name.is_some();
            });
            if !list {
                return Err("malformed JWT header: `crit` is not a list");
            }
            if !strings {
                return Err("malformed JWT header: `crit` holds a non-string");
            }
            if !crit {
                return Err("malformed JWT header: `crit` must not be empty (RFC 7515 §4.1.11)");
            }
        }
    }
    Ok(Header {
        alg,
        kid,
        typ,
        crit,
    })
}

/// Why a key cannot verify a token: what [`verify_signature`] found before any crypto ran. The words are built
/// only for the one refusal that is logged.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Why {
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
}

impl Why {
    /// The words a log line gives it (nothing of the token or the key).
    pub(crate) fn words(&self) -> &'static str {
        match self {
            Why::EncryptionOnly => "the key is for encryption, not signatures",
            Why::KeyAlg => "the key is for another algorithm than the token's",
            Why::KeyOps => "the key's key_ops does not name verify",
            Why::Kty => "the key type does not fit the token's algorithm",
            Why::Curve => "an ES256 token needs a P-256 key",
            Why::Material(why) => why,
            Why::Signature => "the signature does not verify",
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
/// type (RS256 with RSA, ES256 with EC; [`Jwk::unfit`] refuses any other algorithm). The caller checks for critical
/// extensions before selecting a key.
///
/// # Errors
/// The host's crypto failure as a `Fail` (a self-test failure is FAILED, an unsupported algorithm REFUSED).
pub(crate) fn verify_signature<C: Crypto + ?Sized>(
    crypto: &C,
    parts: &Parts<'_>,
    key: &Jwk,
) -> Result<Checked, Fail> {
    let alg = text(&parts.header.alg);
    if let Some(why) = key.unfit(alg) {
        return Ok(Checked::Invalid(why));
    }
    let message = parts.signing_input.as_bytes();
    let signature: &[u8] = &parts.signature;
    let valid = match &key.material {
        Material::Rsa { n, e } if alg == ALG_RS256 => {
            crypto.check_signature(Sig::Rs256, Key::Rsa { n, e }, message, signature)?
        }
        Material::Ec { point } if alg == ALG_ES256 => {
            crypto.check_signature(Sig::Es256, Key::EcPoint(point), message, signature)?
        }
        Material::Unusable(why) => return Ok(Checked::Invalid(Why::Material(why))),
        Material::Rsa { .. } | Material::Ec { .. } => {
            return Ok(Checked::Invalid(Why::Material(
                "the key material is not the kind its type names",
            )))
        }
    };
    Ok(if valid {
        Checked::Valid
    } else {
        Checked::Invalid(Why::Signature)
    })
}
