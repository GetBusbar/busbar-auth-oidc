// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Compact JWS parsing and signature verification delegated to the host (RS256 and ES256 only).
//! Decoded header fields, payloads, and signatures are held in zeroizing buffers.

use crate::credential_json::{self, text, Claims, Fields, Scratch, Text};
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::{Key, Sig};
use busbar_plugin_sdk::secure::SecureVec;

use crate::io::Crypto;
use crate::jwks::{Jwk, Material};

pub(crate) const ALG_RS256: &str = "RS256";
pub(crate) const ALG_ES256: &str = "ES256";
pub(crate) const MAX_JWT_BYTES: usize = 65_536;

#[derive(Debug)]
pub(crate) struct Header {
    /// Only RS256 and ES256 are accepted; `none` and `HS*` are refused to prevent algorithm confusion.
    pub alg: SecureVec,
    pub kid: Option<SecureVec>,
    pub typ: Option<SecureVec>,
    /// RFC 7515 §4.1.11: non-empty `crit` is refused because no critical extensions are supported.
    pub crit: bool,
}

pub(crate) struct Parts<'a> {
    pub header: Header,
    pub signature: SecureVec,
    pub signing_input: &'a str,
}

/// Decode unpadded base64url (RFC 7515 §2) into a zeroizing buffer.
pub(crate) fn decode_wiped(encoded: &str) -> Option<SecureVec> {
    // Refuse padding explicitly because the SDK base64url codec also accepts padded input.
    if encoded.contains('=') {
        return None;
    }
    busbar_plugin_sdk::codec::base64url_decode(encoded.as_bytes())
}

/// Decode only the payload segment of a compact JWS for issuer routing.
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

/// Decode the header and signature segments of a compact JWS without verifying the signature.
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
    let signing_input = &token[..token.len() - s.len() - 1];
    Ok(Parts {
        header,
        signature,
        signing_input,
    })
}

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
        Some(v) if v.kind() == busbar_plugin_sdk::json::JsonType::Null => None,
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
        Some(v) if v.kind() == busbar_plugin_sdk::json::JsonType::Null => {}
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Why {
    EncryptionOnly,
    KeyAlg,
    KeyOps,
    Kty,
    Curve,
    Material(&'static str),
    Signature,
}

impl Why {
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

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Checked {
    Valid,
    Invalid(Why),
}

/// Verify `parts` against `key` via host crypto, enforcing algorithm/key-type compatibility.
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
