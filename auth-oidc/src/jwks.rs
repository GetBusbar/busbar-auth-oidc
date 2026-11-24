// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWKS (JSON Web Key Set) model and verifying-key extraction. Pure data, no I/O (the fetch is [`crate::keys`]). A
//! JWKS is the provider's set of PUBLIC signing keys, each tagged by `kid`; a JWT header's `kid` selects which one
//! verified it. The key material is decoded once, when the set is parsed (once per refresh), never per request.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::jwt::{Why, ALG_ES256, ALG_RS256};

/// JOSE names and coordinate width used in both eligibility and material decoding.
const KEY_TYPE_RSA: &str = "RSA";
const KEY_TYPE_EC: &str = "EC";
const CURVE_P256: &str = "P-256";
const P256_COORDINATE_BYTES: usize = 32;

/// The decoded, verify-ready key material of one [`Jwk`]. `Unusable` carries the reason a per-request decode
/// would raise, so one odd key in a set never poisons the parse of the whole set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Material {
    /// RSA modulus and public exponent, big-endian (from `n` and `e`).
    Rsa {
        /// The modulus.
        n: Vec<u8>,
        /// The public exponent.
        e: Vec<u8>,
    },
    /// An EC public point in uncompressed SEC1 form `0x04 || X || Y` (from `x` and `y`).
    Ec {
        /// `0x04 || X || Y`.
        point: Vec<u8>,
    },
    /// The material was absent, not base64url, or a P-256 coordinate that is not 32 bytes.
    Unusable(&'static str),
}

/// One JSON Web Key, the subset this plugin's algorithms need. Unknown members (`x5c`, ...) are ignored.
#[derive(Debug, Clone)]
pub(crate) struct Jwk {
    /// Key id, matched against a JWT header's `kid` (a key naming none matches only a token naming none).
    pub kid: Option<String>,
    /// Eligibility for each supported algorithm, determined when the key set is read.
    rs256: Option<Why>,
    es256: Option<Why>,
    /// The decoded material.
    pub material: Material,
}

impl Jwk {
    /// Why this key may not verify a token signed with `alg`, `None` when it may: not encryption-only, an `alg`
    /// absent or equal to it, `key_ops` absent or naming `verify`, and the key type `alg` needs (`RS256`: RSA,
    /// `ES256`: EC on P-256; no other algorithm fits any key).
    pub(crate) fn unfit(&self, alg: &str) -> Option<Why> {
        match alg {
            ALG_RS256 => self.rs256,
            ALG_ES256 => self.es256,
            _ => Some(Why::Kty),
        }
    }
}

/// A parsed JWKS: the provider's current set of signing keys.
#[derive(Debug, Clone, Default)]
pub(crate) struct JwkSet {
    /// The usable entries of the document's `keys` array.
    pub keys: Vec<Jwk>,
}

/// The keys a JWKS document holds, and how many entries were skipped as not usable keys.
#[derive(Debug)]
pub(crate) struct Parsed {
    /// The set.
    pub set: JwkSet,
    /// Entries that are not usable JWKs (not an object, no `kty`, a member of the wrong type): RFC 7517 §5 says a
    /// consumer SHOULD ignore keys it cannot use, and one odd entry must not take every other key down with it.
    pub skipped: usize,
}

impl JwkSet {
    /// Parse a JWKS document (the body of a `jwks_uri` GET). A document that parses but carries no keys is
    /// authoritative (the provider may have withdrawn every signing key); a nonempty one whose entries are all
    /// malformed is an error.
    ///
    /// # Errors
    /// Text naming why the document is not a key set (never echoing it).
    pub(crate) fn parse(body: &[u8]) -> Result<Parsed, &'static str> {
        let value: Value =
            sonic_rs::from_slice(body).map_err(|_| "the key set is not a JSON document")?;
        if !value.is_object() {
            return Err("the key set is not a JSON object");
        }
        let Some(entries) = value.get("keys").and_then(|k| k.as_array()) else {
            return Err("the key set has no `keys` array");
        };
        let mut set = JwkSet::default();
        for entry in entries.iter() {
            if let Some(key) = jwk(entry) {
                set.keys.push(key);
            }
        }
        let skipped = entries.len() - set.keys.len();
        if set.keys.is_empty() && skipped > 0 {
            return Err("the key set holds no usable key");
        }
        Ok(Parsed { set, skipped })
    }

    /// The keys a token naming `kid`, signed with `alg`, is tried against: every key whose `kid` matches (RFC 7517
    /// §4.5 lets more than one share one); for a token naming no kid, the set's single usable signing key for
    /// `alg` if there is exactly one, else none.
    pub(crate) fn select<'a>(
        &'a self,
        kid: &'a str,
        alg: &'a str,
    ) -> impl Iterator<Item = &'a Jwk> {
        let candidates = if kid.is_empty() {
            let mut fits = self.keys.iter().filter(|key| key.unfit(alg).is_none());
            match (fits.next(), fits.next()) {
                (Some(key), None) => std::slice::from_ref(key),
                _ => &[],
            }
        } else {
            self.keys.as_slice()
        };
        candidates
            .iter()
            .filter(move |key| kid.is_empty() || key.kid.as_deref() == Some(kid))
    }
}

/// One `keys` entry as a [`Jwk`]; `None` when it is not a usable key.
fn jwk(entry: &Value) -> Option<Jwk> {
    if !entry.is_object() {
        return None;
    }
    let kty = entry.get("kty")?.as_str()?;
    let kid = text(entry, "kid").ok()?.map(str::to_owned);
    let crv = text(entry, "crv").ok()?;
    let key_use = text(entry, "use").ok()?;
    let alg = text(entry, "alg").ok()?;
    let permits_verify = match entry.get("key_ops") {
        None => true,
        Some(v) if v.is_null() => true,
        Some(v) => {
            let mut verify = false;
            for op in v.as_array()?.iter() {
                verify |= op.as_str()? == "verify";
            }
            verify
        }
    };
    let unfit = |candidate| {
        if key_use == Some("enc") {
            return Some(Why::EncryptionOnly);
        }
        if alg.is_some_and(|alg| alg != candidate) {
            return Some(Why::KeyAlg);
        }
        if !permits_verify {
            return Some(Why::KeyOps);
        }
        match candidate {
            ALG_RS256 if kty == KEY_TYPE_RSA => None,
            ALG_ES256 if kty == KEY_TYPE_EC => (crv != Some(CURVE_P256)).then_some(Why::Curve),
            _ => Some(Why::Kty),
        }
    };
    Some(Jwk {
        kid,
        rs256: unfit(ALG_RS256),
        es256: unfit(ALG_ES256),
        material: material(entry, kty, crv),
    })
}

/// A string member: absent or `null` is `Ok(None)`, any other type is `Err`.
fn text<'a>(entry: &'a Value, name: &str) -> Result<Option<&'a str>, ()> {
    match entry.get(name) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or(()),
    }
}

/// The key material `kty` names, decoded from the entry's base64url members.
fn material(entry: &Value, kty: &str, crv: Option<&str>) -> Material {
    let field = |name: &str, what: &'static str| -> Result<Vec<u8>, &'static str> {
        let encoded = text(entry, name).ok().flatten().ok_or(what)?;
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "a key member is not base64url")
    };
    match kty {
        KEY_TYPE_RSA => {
            let n = match field("n", "an RSA key has no modulus") {
                Ok(n) => n,
                Err(why) => return Material::Unusable(why),
            };
            let e = match field("e", "an RSA key has no exponent") {
                Ok(e) => e,
                Err(why) => return Material::Unusable(why),
            };
            Material::Rsa { n, e }
        }
        KEY_TYPE_EC => {
            let mut point = match field("x", "an EC key has no x coordinate") {
                Ok(x) => x,
                Err(why) => return Material::Unusable(why),
            };
            let y = match field("y", "an EC key has no y coordinate") {
                Ok(y) => y,
                Err(why) => return Material::Unusable(why),
            };
            // RFC 7518 sections 6.2.1.2 and 6.2.1.3: each P-256 coordinate is exactly 32 octets.
            if crv == Some(CURVE_P256)
                && (point.len() != P256_COORDINATE_BYTES || y.len() != P256_COORDINATE_BYTES)
            {
                return Material::Unusable("a P-256 coordinate is not 32 bytes");
            }
            point.insert(0, 0x04);
            point.extend_from_slice(&y);
            Material::Ec { point }
        }
        _ => Material::Unusable("the key type is not RSA or EC"),
    }
}
