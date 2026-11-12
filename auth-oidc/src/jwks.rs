// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWKS parsing and verifying-key extraction; key material is decoded once per refresh.

use std::collections::{HashMap, HashSet};

use busbar_plugin_sdk::secure::SecureVec;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::jwt::{Why, ALG_ES256, ALG_RS256};

/// Single source of truth for verifiable `(kty, alg)` pairs; all other `kty` values are skipped at parse.
pub(crate) const VERIFIABLE: [(&str, &str); 2] = [("RSA", ALG_RS256), ("EC", ALG_ES256)];

const _: () = assert!(VERIFIABLE.len() == 2);

fn slot_for(alg: &str) -> Option<usize> {
    if alg == VERIFIABLE[0].1 {
        Some(0)
    } else if alg == VERIFIABLE[1].1 {
        Some(1)
    } else {
        None
    }
}

pub(crate) fn kty_for(alg: &str) -> Option<&'static str> {
    slot_for(alg).map(|slot| VERIFIABLE[slot].0)
}

pub(crate) fn supports_alg(alg: &str) -> bool {
    kty_for(alg).is_some()
}

fn supports_kty(kty: &str) -> bool {
    VERIFIABLE.iter().any(|(k, _)| *k == kty)
}

const SKIPPED_SAMPLE: usize = 8;
pub(crate) const MAX_JWKS_KEYS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Material {
    /// Big-endian RSA modulus and public exponent.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Uncompressed SEC1 EC point (`0x04 || X || Y`).
    Ec {
        point: Vec<u8>,
    },
    Unusable(&'static str),
}

#[derive(Debug, Clone)]
pub(crate) struct Jwk {
    pub kty: String,
    pub kid: Option<String>,
    pub crv: Option<String>,
    pub key_use: Option<String>,
    pub alg: Option<String>,
    pub verifies: bool,
    pub material: Material,
}

impl Jwk {
    /// Returns the reason this key cannot verify `alg` (RFC 7517 §§4.2-4.4), or `None` if usable.
    pub(crate) fn unfit(&self, alg: &str) -> Option<Why> {
        if !signs(self.key_use.as_deref()) {
            return Some(Why::KeyUse);
        }
        if self.alg.as_deref().is_some_and(|a| a != alg) {
            return Some(Why::KeyAlg);
        }
        if !self.verifies {
            return Some(Why::KeyOps);
        }
        if kty_for(alg) != Some(self.kty.as_str()) {
            return Some(Why::Kty);
        }
        (alg == ALG_ES256 && self.crv.as_deref() != Some("P-256")).then_some(Why::Curve)
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct JwkSet {
    pub keys: Vec<Jwk>,
    by_kid: HashMap<String, Vec<usize>>,
    /// Lone usable signing key per [`VERIFIABLE`] slot, used when a JWT omits `kid`.
    lone: [Option<usize>; VERIFIABLE.len()],
}

#[derive(Debug)]
pub(crate) struct Parsed {
    pub set: JwkSet,
    pub malformed: usize,
    pub unsupported: usize,
    /// Sampled `(kid, kty)` pairs for skipped unsupported keys (names only, never key material).
    pub skipped: Vec<(Option<String>, String)>,
}

impl JwkSet {
    /// Parse a JWKS JSON body. A nonempty array of solely malformed entries is rejected; well-formed
    /// unsupported key types or an empty array cleanly withdraw active signing keys.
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
        if entries.len() > MAX_JWKS_KEYS {
            return Err("the key set has more than 256 keys");
        }
        let mut set = JwkSet::default();
        let mut seen = 0usize;
        let mut unsupported = 0usize;
        let mut skipped = Vec::new();
        for entry in entries.iter() {
            seen += 1;
            // OIDC Discovery §3 requires public key sets. A response containing a
            // private or symmetric key is a provider protocol error even if a sibling is usable.
            if contains_private_key(entry) {
                return Err("the public key set contains private or symmetric key material");
            }
            if let Some(kty) = entry.get("kty").and_then(|k| k.as_str()) {
                if !supports_kty(kty) {
                    if let Some(kid) = unsupported_public_jwk(entry, kty) {
                        unsupported += 1;
                        if skipped.len() < SKIPPED_SAMPLE {
                            skipped.push((kid, kty.to_owned()));
                        }
                    }
                    continue;
                }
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
        let malformed = seen - unsupported - set.keys.len()
            + set
                .keys
                .iter()
                .filter(|key| matches!(key.material, Material::Unusable(_)))
                .count();
        // Well-formed unsupported keys (e.g. rollover to EdDSA) withdraw active keys; reject only if all malformed.
        if seen > 0 && seen == malformed {
            return Err("the key set holds only malformed entries");
        }
        for (slot, (_, alg)) in set.lone.iter_mut().zip(VERIFIABLE) {
            *slot = lone_signing_key(&set.keys, alg);
        }
        Ok(Parsed {
            set,
            malformed,
            unsupported,
            skipped,
        })
    }

    /// Keys matching `kid` (RFC 7517 §4.5 allows duplicates), or the lone usable key for `alg` when `kid` is absent.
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
        let lone = match kid {
            None => slot_for(alg).and_then(|slot| self.lone[slot]),
            Some(_) => None,
        };
        named.chain(lone.map(|index| &self.keys[index]))
    }
}

fn lone_signing_key(keys: &[Jwk], alg: &str) -> Option<usize> {
    let mut usable = keys.iter().enumerate().filter(|(_, key)| {
        key.unfit(alg).is_none() && !matches!(key.material, Material::Unusable(_))
    });
    let (index, _) = usable.next()?;
    usable.next().is_none().then_some(index)
}

// RFC 7517 §4.2: `use` is case-sensitive and only `sig` names signature use; an unstated use is unrestricted.
fn signs(key_use: Option<&str>) -> bool {
    key_use.is_none_or(|name| name == "sig")
}

fn contains_private_key(entry: &Value) -> bool {
    let Some(object) = entry.as_object() else {
        return false;
    };
    // Every `kty` counts: a repeated one must not hide the key material that another of them names.
    // Scan in O(N) without repeated linear lookups per `kty`.
    let (mut rsa, mut ec_or_okp, mut akp, mut oct) = (false, false, false, false);
    for (name, val) in object.iter() {
        if name == "kty" {
            match val.as_str() {
                Some("RSA") => rsa = true,
                Some("EC" | "OKP") => ec_or_okp = true,
                Some("AKP") => akp = true,
                Some("oct") => oct = true,
                _ => {}
            }
        }
    }
    if !(rsa || ec_or_okp || akp || oct) {
        return false;
    }
    object.iter().any(|(name, _)| {
        (rsa && matches!(name, "d" | "p" | "q" | "dp" | "dq" | "qi" | "oth"))
            || (ec_or_okp && name == "d")
            || (akp && name == "priv")
            || (oct && name == "k")
    })
}

// Validate unsupported public JWK types (RFC 8037 §2 OKP, RFC 9881 AKP) before counting them as a valid rollover.
fn unsupported_public_jwk(entry: &Value, kty: &str) -> Option<Option<String>> {
    if !unique_names(entry.as_object()?) {
        return None;
    }
    let kid = text(entry, "kid").ok()?;
    let _ = text(entry, "use").ok()?;
    let alg = text(entry, "alg").ok()?;
    let _ = parse_key_ops(entry).ok()?;
    match kty {
        "OKP" => {
            let crv = text(entry, "crv").ok()?.filter(|curve| !curve.is_empty())?;
            let x = base64url_field(entry, "x", "an OKP key has no x parameter").ok()?;
            let size = match crv.as_str() {
                "Ed25519" | "X25519" => Some(32),
                "X448" => Some(56),
                "Ed448" => Some(57),
                _ => None,
            };
            if x.is_empty() || size.is_some_and(|size| x.len() != size) {
                return None;
            }
            Some(kid)
        }
        "AKP" => {
            if alg.as_deref().is_none_or(str::is_empty) {
                return None;
            }
            let public = base64url_field(entry, "pub", "an AKP key has no pub parameter").ok()?;
            (!public.is_empty()).then_some(kid)
        }
        _ => None,
    }
}

// RFC 7517 §4.3: `key_ops` must be absent, null, or an array of unique strings.
fn parse_key_ops(entry: &Value) -> Result<Option<Vec<String>>, ()> {
    match entry.get("key_ops") {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => {
            let mut ops = Vec::new();
            let mut seen = HashSet::new();
            for op in v.as_array().ok_or(())?.iter() {
                let op = op.as_str().ok_or(())?;
                if !seen.insert(op) {
                    return Err(());
                }
                ops.push(op.to_owned());
            }
            Ok(Some(ops))
        }
    }
}

fn jwk(entry: &Value) -> Option<Jwk> {
    if !unique_names(entry.as_object()?) {
        return None;
    }
    let kty = entry.get("kty")?.as_str()?.to_owned();
    if kty.is_empty() || kty == "oct" {
        return None;
    }
    let kid = text(entry, "kid").ok()?;
    let crv = text(entry, "crv").ok()?;
    let key_use = text(entry, "use").ok()?;
    let alg = text(entry, "alg").ok()?;
    let key_ops = parse_key_ops(entry).ok()?;
    let verifies = key_ops
        .as_ref()
        .is_none_or(|ops| ops.iter().any(|op| op == "verify"));
    let mut material = material(entry, &kty, crv.as_deref());
    // The host's RS256 verifier accepts 2048-8192-bit moduli.
    if let Material::Rsa { n, .. } = &material {
        let signing = signs(key_use.as_deref())
            && alg.as_deref().is_none_or(|name| name == ALG_RS256)
            && verifies;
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
        verifies,
        material,
    })
}

// RFC 7517 §§5 and 5.1 permit rejecting duplicate member names in a key or key set.
fn unique_names(object: &sonic_rs::Object) -> bool {
    let mut seen = HashSet::with_capacity(object.len());
    object.iter().all(|(name, _)| seen.insert(name))
}

fn text(entry: &Value, name: &str) -> Result<Option<String>, ()> {
    match entry.get(name) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v.as_str().map(|s| Some(s.to_owned())).ok_or(()),
    }
}

fn base64url_field(entry: &Value, name: &str, what: &'static str) -> Result<Vec<u8>, &'static str> {
    let encoded = text(entry, name)
        .ok()
        .flatten()
        .filter(|encoded| !encoded.is_empty())
        .ok_or(what)?;
    // Refuse padding explicitly because the SDK base64url codec also accepts padded input.
    if encoded.contains('=') {
        return Err("a key member is not base64url");
    }
    busbar_plugin_sdk::codec::base64url_decode(encoded.as_bytes())
        .map(SecureVec::into_vec)
        .ok_or("a key member is not base64url")
}

fn material(entry: &Value, kty: &str, crv: Option<&str>) -> Material {
    match kty {
        "RSA" => {
            let n = match base64url_field(entry, "n", "an RSA key has no modulus") {
                Ok(n) => n,
                Err(why) => return Material::Unusable(why),
            };
            let e = match base64url_field(entry, "e", "an RSA key has no exponent") {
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
            let mut point = match base64url_field(entry, "x", "an EC key has no x coordinate") {
                Ok(x) => x,
                Err(why) => return Material::Unusable(why),
            };
            let y = match base64url_field(entry, "y", "an EC key has no y coordinate") {
                Ok(y) => y,
                Err(why) => return Material::Unusable(why),
            };
            // RFC 7518 §§6.2.1.2-3: coordinates have the full width of the curve.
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
