// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWKS (JSON Web Key Set) model and verifying-key extraction. Pure data, no I/O (the fetch is [`crate::keys`]). A
//! JWKS is the provider's set of PUBLIC signing keys, each tagged by `kid`; a JWT header's `kid` selects which one
//! verified it. The key material is decoded once, when the set is parsed (once per refresh), never per request.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::jwt::{Why, ALG_ES256, ALG_RS256};

/// The decoded key material of one [`Jwk`]. `Unusable` preserves the reason for an unsupported key type or
/// malformed material, including for a malformed entry retained alongside valid keys.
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
    /// The key type is unsupported or its material cannot be decoded.
    Unusable(&'static str),
}

/// One JSON Web Key, the subset this plugin's algorithms need. Unknown members (`x5c`, ...) are ignored.
#[derive(Debug, Clone)]
pub(crate) struct Jwk {
    /// Key type: `RSA` or `EC`.
    pub kty: String,
    /// Key id, matched exactly when the JWT header includes a `kid`.
    pub kid: Option<String>,
    /// EC curve name (`P-256` for ES256).
    pub crv: Option<String>,
    /// Public key use (RFC 7517 §4.2): a key marked `enc` never verifies a signature.
    pub key_use: Option<String>,
    /// The one algorithm the key is for (RFC 7517 §4.4), when it names one.
    pub alg: Option<String>,
    /// The operations the key is for (RFC 7517 §4.3): when present it must name `verify`.
    pub key_ops: Option<Vec<String>>,
    /// The decoded material.
    pub material: Material,
}

impl Jwk {
    /// Why this key may not verify a token signed with `alg`, `None` when it may: not encryption-only, an `alg`
    /// absent or equal to it, `key_ops` absent or naming `verify`, and the key type `alg` needs (`RS256`: RSA,
    /// `ES256`: EC on P-256; no other algorithm fits any key).
    pub(crate) fn unfit(&self, alg: &str) -> Option<Why> {
        if self.key_use.as_deref() == Some("enc") {
            return Some(Why::EncryptionOnly);
        }
        if self.alg.as_deref().is_some_and(|a| a != alg) {
            return Some(Why::KeyAlg);
        }
        if self
            .key_ops
            .as_ref()
            .is_some_and(|ops| !ops.iter().any(|op| op == "verify"))
        {
            return Some(Why::KeyOps);
        }
        match alg {
            ALG_RS256 if self.kty == "RSA" => None,
            ALG_ES256 if self.kty == "EC" => {
                (self.crv.as_deref() != Some("P-256")).then_some(Why::Curve)
            }
            _ => Some(Why::Kty),
        }
    }
}

/// A parsed JWKS: the provider's current set of signing keys.
#[derive(Debug, Clone, Default)]
pub(crate) struct JwkSet {
    /// The parsed entries of the document's `keys` array.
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
    /// Parse a JWKS document (the body of a `jwks_uri` GET). An empty array or one containing only valid keys
    /// unsuitable for verification can withdraw the provider's signing keys. A nonempty array containing only
    /// malformed entries is an error.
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
        let mut seen = 0usize;
        for entry in entries.iter() {
            seen += 1;
            if let Some(key) = jwk(entry) {
                set.keys.push(key);
            }
        }
        let skipped = seen - set.keys.len();
        if seen > 0
            && set.keys.iter().all(|key| {
                matches!(key.kty.as_str(), "RSA" | "EC")
                    && matches!(key.material, Material::Unusable(_))
            })
        {
            return Err("the key set holds only malformed entries");
        }
        Ok(Parsed { set, skipped })
    }

    /// The keys a token naming `kid`, signed with `alg`, is tried against: every key whose `kid` matches (RFC 7517
    /// §4.5 lets more than one share one); for a token naming no kid, the set's single usable signing key for
    /// `alg` if there is exactly one, else none.
    pub(crate) fn select<'a>(
        &'a self,
        kid: Option<&'a str>,
        alg: &'a str,
    ) -> impl Iterator<Item = &'a Jwk> {
        let fits = move |k: &&Jwk| {
            k.unfit(alg).is_none()
                && matches!(
                    (alg, &k.material),
                    (ALG_RS256, Material::Rsa { .. }) | (ALG_ES256, Material::Ec { .. })
                )
        };
        let lone = kid.is_none() && self.keys.iter().filter(fits).take(2).count() == 1;
        self.keys.iter().filter(move |k| match kid {
            Some(kid) => k.kid.as_deref() == Some(kid),
            None => lone && fits(k),
        })
    }
}

/// One `keys` entry as a [`Jwk`]; `None` when it is not a usable key.
fn jwk(entry: &Value) -> Option<Jwk> {
    if !entry.is_object() {
        return None;
    }
    let kty = entry.get("kty")?.as_str()?.to_owned();
    let kid = text(entry, "kid").ok()?;
    let crv = text(entry, "crv").ok()?;
    let key_use = text(entry, "use").ok()?;
    let alg = text(entry, "alg").ok()?;
    let key_ops = match entry.get("key_ops") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => {
            let mut ops = Vec::new();
            for op in v.as_array()?.iter() {
                ops.push(op.as_str()?.to_owned());
            }
            Some(ops)
        }
    };
    let material = material(entry, &kty, crv.as_deref());
    Some(Jwk {
        kty,
        kid,
        crv,
        key_use,
        alg,
        key_ops,
        material,
    })
}

/// A string member: absent or `null` is `Ok(None)`, any other type is `Err`.
fn text(entry: &Value, name: &str) -> Result<Option<String>, ()> {
    match entry.get(name) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or(()),
    }
}

/// The key material `kty` names, decoded from the entry's base64url members.
fn material(entry: &Value, kty: &str, crv: Option<&str>) -> Material {
    let field = |name: &str, what: &'static str| -> Result<Vec<u8>, &'static str> {
        let encoded = text(entry, name)
            .ok()
            .flatten()
            .filter(|encoded| !encoded.is_empty())
            .ok_or(what)?;
        URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| "a key member is not base64url")
    };
    match kty {
        "RSA" => {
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
        "EC" => {
            let Some(crv) = crv.filter(|curve| !curve.is_empty()) else {
                return Material::Unusable("an EC key has no curve");
            };
            let mut point = match field("x", "an EC key has no x coordinate") {
                Ok(x) => x,
                Err(why) => return Material::Unusable(why),
            };
            let y = match field("y", "an EC key has no y coordinate") {
                Ok(y) => y,
                Err(why) => return Material::Unusable(why),
            };
            // RFC 7518 sections 6.2.1.2 and 6.2.1.3: each P-256 coordinate is exactly 32 octets.
            if crv == "P-256" && (point.len() != 32 || y.len() != 32) {
                return Material::Unusable("a P-256 coordinate is not 32 bytes");
            }
            point.insert(0, 0x04);
            point.extend_from_slice(&y);
            Material::Ec { point }
        }
        _ => Material::Unusable("the key type is not RSA or EC"),
    }
}
