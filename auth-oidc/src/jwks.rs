// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! JWKS (JSON Web Key Set) model and verifying-key extraction. Pure data, no I/O (the fetch is [`crate::keys`]). A
//! JWKS is the provider's set of PUBLIC signing keys, each tagged by `kid`; a JWT header's `kid` selects which one
//! verified it. The key material is decoded once, when the set is parsed (once per refresh), never per request.

use std::collections::{HashMap, HashSet};

use busbar_plugin_sdk::secure::SecureVec;
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

use crate::jwt::{Why, ALG_ES256, ALG_RS256};

/// The ONE list of key shapes this plugin can verify: JWK `kty` paired with the JWS `alg` it verifies. Parsing
/// (which keys are admitted), key fitness and the kidless lone-key slots, and the verifier gate all derive from
/// it, so they cannot drift. A JWK of any other `kty` (`OKP`, `AKP`, ...) is skipped at parse time.
pub(crate) const VERIFIABLE: [(&str, &str); 2] = [("RSA", ALG_RS256), ("EC", ALG_ES256)];

const _: () = assert!(VERIFIABLE.len() == 2);

/// The [`VERIFIABLE`] slot of `alg`, `None` when no admitted key shape verifies it.
fn slot_for(alg: &str) -> Option<usize> {
    if alg == VERIFIABLE[0].1 {
        Some(0)
    } else if alg == VERIFIABLE[1].1 {
        Some(1)
    } else {
        None
    }
}

/// The `kty` that verifies `alg`, `None` when no admitted key shape does.
pub(crate) fn kty_for(alg: &str) -> Option<&'static str> {
    slot_for(alg).map(|slot| VERIFIABLE[slot].0)
}

/// Whether `alg` is one this plugin can verify.
pub(crate) fn supports_alg(alg: &str) -> bool {
    kty_for(alg).is_some()
}

fn supports_kty(kty: &str) -> bool {
    VERIFIABLE.iter().any(|(k, _)| *k == kty)
}

/// Most skipped entries one [`Parsed`] remembers by name; the count is exact.
const SKIPPED_SAMPLE: usize = 8;
/// Maximum number of entries permitted in a JWKS `keys` array.
pub(crate) const MAX_JWKS_KEYS: usize = 256;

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
    /// The key material cannot be decoded.
    Unusable(&'static str),
}

/// One JSON Web Key, the subset this plugin's algorithms need. Unknown members (`x5c`, ...) are ignored.
#[derive(Debug, Clone)]
pub(crate) struct Jwk {
    /// Key type: only the types in [`VERIFIABLE`] are admitted.
    pub kty: String,
    /// Key id, matched exactly when the JWT header includes a `kid`.
    pub kid: Option<String>,
    /// EC curve name (`P-256` for ES256).
    pub crv: Option<String>,
    /// Public key use (RFC 7517 §4.2): a key marked `enc` never verifies a signature.
    pub key_use: Option<String>,
    /// The one algorithm the key is for (RFC 7517 §4.4), when it names one.
    pub alg: Option<String>,
    /// Whether key_ops permits verification, decided once when the key is parsed.
    pub verifies: bool,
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
        if !self.verifies {
            return Some(Why::KeyOps);
        }
        if kty_for(alg) != Some(self.kty.as_str()) {
            return Some(Why::Kty);
        }
        (alg == ALG_ES256 && self.crv.as_deref() != Some("P-256")).then_some(Why::Curve)
    }
}

/// A parsed JWKS: the provider's current set of signing keys.
#[derive(Debug, Clone, Default)]
pub(crate) struct JwkSet {
    /// The parsed entries of the document's `keys` array.
    pub keys: Vec<Jwk>,
    by_kid: HashMap<String, Vec<usize>>,
    /// The single usable signing key per [`VERIFIABLE`] entry, for kidless tokens.
    lone: [Option<usize>; VERIFIABLE.len()],
}

/// The keys a JWKS document holds, how many entries were malformed, and which were skipped for a key type this
/// plugin cannot verify.
#[derive(Debug)]
pub(crate) struct Parsed {
    /// The set.
    pub set: JwkSet,
    /// Structurally malformed entries, including retained named keys with unusable material.
    pub malformed: usize,
    /// Entries skipped because their `kty` is not in [`VERIFIABLE`] (never admitted to the set).
    pub unsupported: usize,
    /// Up to a few of those, as (`kid`, `kty`): names only, never key material.
    pub skipped: Vec<(Option<String>, String)>,
}

impl JwkSet {
    /// Parse a JWKS document (the body of a `jwks_uri` GET). An empty array, one whose admitted keys cannot
    /// sign, or one whose keys are all of a type this plugin cannot verify (not in [`VERIFIABLE`], skipped and
    /// counted in [`Parsed::unsupported`]) withdraws the provider's signing keys. A nonempty array containing only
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
        // Keys of a type this plugin cannot verify are a provider's well-formed keys, not malformed entries: a set
        // of only those (a provider that moved to EdDSA and withdrew its RSA keys) withdraws the signing keys held,
        // so the withdrawn keys stop verifying. Only a set that is nothing but malformed entries is refused.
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
        let lone = match kid {
            None => slot_for(alg).and_then(|slot| self.lone[slot]),
            Some(_) => None,
        };
        named.chain(lone.map(|index| &self.keys[index]))
    }
}

/// A kidless token needs exactly one compatible signing key, fixed for each published snapshot.
fn lone_signing_key(keys: &[Jwk], alg: &str) -> Option<usize> {
    let mut usable = keys.iter().enumerate().filter(|(_, key)| {
        key.unfit(alg).is_none() && !matches!(key.material, Material::Unusable(_))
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

/// Validate an unsupported public JWK entry (RFC 8037 §2 `OKP`, RFC 9881 `AKP`) before it may be
/// counted as a legitimate rollover or authorize withdrawal of active signing keys. Returns
/// `Some(kid)` when structurally well-formed, or `None` when malformed.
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

/// Parse `key_ops` (RFC 7517 §4.3): absent or `null` is `Ok(None)`, an array of unique strings is
/// `Ok(Some(ops))`, any other shape is `Err(())`.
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
    let key_ops = parse_key_ops(entry).ok()?;
    let verifies = key_ops
        .as_ref()
        .is_none_or(|ops| ops.iter().any(|op| op == "verify"));
    let mut material = material(entry, &kty, crv.as_deref());
    // The host's RS256 verifier accepts 2048–8192-bit moduli.
    if let Material::Rsa { n, .. } = &material {
        let signing = key_use.as_deref() != Some("enc")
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

/// Decode one mandatory unpadded base64url JWK parameter.
fn base64url_field(entry: &Value, name: &str, what: &'static str) -> Result<Vec<u8>, &'static str> {
    let encoded = text(entry, name)
        .ok()
        .flatten()
        .filter(|encoded| !encoded.is_empty())
        .ok_or(what)?;
    // Unpadded base64url only: the sdk codec also reads a padded value, so padding is refused here.
    if encoded.contains('=') {
        return Err("a key member is not base64url");
    }
    busbar_plugin_sdk::codec::base64url_decode(encoded.as_bytes())
        .map(SecureVec::into_vec)
        .ok_or("a key member is not base64url")
}

/// The key material `kty` names, decoded from the entry's base64url members.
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
