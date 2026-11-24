// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWKS (JSON Web Key Set) model and verifying-key extraction. Pure data, no I/O (the fetch is [`crate::keys`]). A
//! JWKS is the provider's set of PUBLIC signing keys, each tagged by `kid`; a JWT header's `kid` selects which one
//! verified it. The key material is decoded once, when the set is parsed (once per refresh), never per request.

use std::collections::{HashMap, HashSet};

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
    /// Key type: `RSA` or `EC` verify; any other non-`oct` type (`OKP`, `AKP`, ...) is kept with unusable material.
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
    by_kid: HashMap<String, Vec<usize>>,
    lone_rs256: Option<usize>,
    lone_es256: Option<usize>,
}

/// The keys a JWKS document holds, and how many entries were malformed.
#[derive(Debug)]
pub(crate) struct Parsed {
    /// The set.
    pub set: JwkSet,
    /// Structurally malformed entries, including retained named keys with unusable material.
    pub malformed: usize,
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
        let object = value
            .as_object()
            .ok_or("the key set is not a JSON object")?;
        if !unique_names(object) {
            return Err("the key set has duplicate member names");
        }
        let Some(entries) = value.get("keys").and_then(|k| k.as_array()) else {
            return Err("the key set has no `keys` array");
        };
        let mut set = JwkSet::default();
        let mut seen = 0usize;
        for entry in entries.iter() {
            seen += 1;
            // OIDC Discovery §3 requires public key sets. A response containing a
            // private or symmetric key is a provider protocol error even if a sibling is usable.
            if contains_private_key(entry) {
                return Err("the public key set contains private or symmetric key material");
            }
            if let Some(key) = jwk(entry) {
                if let Some(kid) = &key.kid {
                    set.by_kid
                        .entry(kid.clone())
                        .or_default()
                        .push(set.keys.len());
                }
                set.keys.push(key);
            }
        }
        let malformed = seen - set.keys.len()
            + set
                .keys
                .iter()
                .filter(|key| {
                    matches!(key.kty.as_str(), "RSA" | "EC")
                        && matches!(key.material, Material::Unusable(_))
                })
                .count();
        if seen > 0 && seen == malformed {
            return Err("the key set holds only malformed entries");
        }
        set.lone_rs256 = lone_signing_key(&set.keys, ALG_RS256);
        set.lone_es256 = lone_signing_key(&set.keys, ALG_ES256);
        Ok(Parsed { set, malformed })
    }

    /// The keys a token naming `kid`, signed with `alg`, is tried against: every key whose `kid` matches (RFC 7517
    /// §4.5 lets more than one share one); for a token naming no kid, the set's single usable signing key for
    /// `alg` if there is exactly one, else none.
    pub(crate) fn select<'a>(
        &'a self,
        kid: Option<&'a str>,
        alg: &'a str,
    ) -> impl Iterator<Item = &'a Jwk> {
        let named = kid
            .and_then(|id| self.by_kid.get(id))
            .into_iter()
            .flatten()
            .map(|&index| &self.keys[index]);
        let lone = match (kid, alg) {
            (None, ALG_RS256) => self.lone_rs256,
            (None, ALG_ES256) => self.lone_es256,
            _ => None,
        };
        named.chain(lone.map(|index| &self.keys[index]))
    }
}

/// A kidless token needs exactly one compatible signing key, fixed for each published snapshot.
fn lone_signing_key(keys: &[Jwk], alg: &str) -> Option<usize> {
    let mut usable = keys.iter().enumerate().filter(|(_, key)| {
        key.unfit(alg).is_none()
            && matches!(
                (alg, &key.material),
                (ALG_RS256, Material::Rsa { .. }) | (ALG_ES256, Material::Ec { .. })
            )
    });
    let (index, _) = usable.next()?;
    usable.next().is_none().then_some(index)
}

fn contains_private_key(entry: &Value) -> bool {
    let private: &[&str] = match entry.get("kty").and_then(|k| k.as_str()) {
        Some("RSA") => &["d", "p", "q", "dp", "dq", "qi", "oth"],
        Some("EC" | "OKP") => &["d"],
        Some("AKP") => &["priv"],
        Some("oct") => &["k"],
        _ => return false,
    };
    private.iter().any(|&name| entry.get(name).is_some())
}

/// One `keys` entry as a [`Jwk`]; `None` when it is not a usable key.
fn jwk(entry: &Value) -> Option<Jwk> {
    if !unique_names(entry.as_object()?) {
        return None;
    }
    let kty = entry.get("kty")?.as_str()?.to_owned();
    if kty.is_empty() || kty == "oct" {
        // Discovery publishes public keys. A symmetric key cannot be published here.
        return None;
    }
    let kid = text(entry, "kid").ok()?;
    let crv = text(entry, "crv").ok()?;
    let key_use = text(entry, "use").ok()?;
    let alg = text(entry, "alg").ok()?;
    let key_ops = match entry.get("key_ops") {
        None => None,
        Some(v) if v.is_null() => None,
        Some(v) => {
            let mut ops = Vec::new();
            let mut seen = HashSet::new();
            for op in v.as_array()?.iter() {
                let op = op.as_str()?;
                if !seen.insert(op) {
                    return None;
                }
                ops.push(op.to_owned());
            }
            Some(ops)
        }
    };
    if kty == "OKP" {
        let curve = crv.as_deref().filter(|curve| !curve.is_empty())?;
        let x = URL_SAFE_NO_PAD.decode(entry.get("x")?.as_str()?).ok()?;
        let size = match curve {
            "Ed25519" | "X25519" => Some(32),
            "Ed448" => Some(57),
            "X448" => Some(56),
            _ => None,
        };
        if x.is_empty() || size.is_some_and(|size| x.len() != size) {
            return None;
        }
    }
    if kty == "AKP" {
        let name = alg.as_deref().filter(|name| !name.is_empty())?;
        let public = URL_SAFE_NO_PAD.decode(entry.get("pub")?.as_str()?).ok()?;
        let size = match name {
            "ML-DSA-44" => Some(1312),
            "ML-DSA-65" => Some(1952),
            "ML-DSA-87" => Some(2592),
            _ => None,
        };
        if public.is_empty() || size.is_some_and(|size| size != public.len()) {
            return None;
        }
    }
    let mut material = material(entry, &kty, crv.as_deref());
    // The host's RS256 verifier accepts 2048–8192-bit moduli.
    if let Material::Rsa { n, .. } = &material {
        let signing = key_use.as_deref() != Some("enc")
            && alg.as_deref().is_none_or(|name| name == ALG_RS256)
            && key_ops
                .as_ref()
                .is_none_or(|ops| ops.iter().any(|op| op == "verify"));
        let bits = n.len() * 8 - n[0].leading_zeros() as usize;
        if signing && !(2048..=8192).contains(&bits) {
            material = Material::Unusable("the RSA modulus is outside the host's RS256 size range");
        }
    }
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

/// RFC 7517 §§5 and 5.1 permit a reader to reject duplicate names in a key or key set.
fn unique_names(object: &sonic_rs::Object) -> bool {
    let mut seen = HashSet::with_capacity(object.len());
    object.iter().all(|(name, _)| seen.insert(name))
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
            // RFC 7518 base64urlUInt uses the shortest big-endian encoding. RFC 8017
            // requires odd n and e and 3 <= e < n. Full cryptographic validation belongs to the host.
            let odd_integer = |v: &[u8]| {
                v.first().is_some_and(|b| *b != 0) && v.last().is_some_and(|b| b & 1 != 0)
            };
            if !odd_integer(&n)
                || !odd_integer(&e)
                || e.as_slice() == [1]
                || (e.len(), e.as_slice()) >= (n.len(), n.as_slice())
            {
                return Material::Unusable("an RSA public key has invalid integer parameters");
            }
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
            // RFC 7518 §§6.2.1.2–3: coordinates have the full width of the curve.
            let size = match crv {
                "P-256" | "secp256k1" => Some(32),
                "P-384" => Some(48),
                "P-521" => Some(66),
                _ => None,
            };
            if size.is_some_and(|size| point.len() != size || y.len() != size) {
                return Material::Unusable("an EC coordinate has the wrong length");
            }
            if crv == "P-256" {
                // SEC 2 §2.4.2: uncompressed coordinates are unsigned field elements below p.
                const P: [u8; 32] = [
                    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                ];
                if point.as_slice() >= P.as_slice() || y.as_slice() >= P.as_slice() {
                    return Material::Unusable("a P-256 coordinate is outside its field");
                }
            }
            point.insert(0, 0x04);
            point.extend_from_slice(&y);
            Material::Ec { point }
        }
        _ => Material::Unusable("the key type is not RSA or EC"),
    }
}
