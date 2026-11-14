// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ISSUER PROBE: the `iss` an UNVERIFIED claims payload names, read without building its
//! claims document. Issuer routing runs on every bearer this provider is handed, a token for
//! another IdP in the chain included (never cached, since a PASS is not), so the probe walks the
//! payload once and keeps nothing but `iss`.
//!
//! It answers what decoding the payload as a [`serde_json::Value`] and reading its `iss` would:
//! every value is visited through the same `deserialize_any` the `Value` decoder uses (so numbers,
//! strings, escapes, nesting depth and trailing bytes are judged by `serde_json` exactly as there),
//! a repeated `iss` is the last one, and a payload that is not an object names none. The one key
//! the `Value` decoder treats specially (the `serde_json` private number and raw-value tokens, by
//! content) is left to that decoder: the probe answers `None`, as for anything it refuses.

use std::borrow::Cow;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// The map keys `serde_json`'s `Value` decoder classifies by content.
const PRIVATE_KEYS: [&str; 2] = [
    "$serde_json::private::Number",
    "$serde_json::private::RawValue",
];

/// The `iss` of `payload`: `Some(Some(iss))` for a JSON object whose last `iss` is a string,
/// `Some(None)` for a JSON document naming no string `iss`, and `None` when the probe leaves the
/// answer to the `Value` decoder (a document `serde_json` refuses, or one using a private key).
pub(crate) fn iss(payload: &[u8]) -> Option<Option<Cow<'_, str>>> {
    let range = payload.as_ptr() as usize..payload.as_ptr() as usize + payload.len();
    let mut de = serde_json::Deserializer::from_slice(payload);
    let found = Walk { range, top: true }.deserialize(&mut de).ok()?;
    de.end().ok()?;
    Some(found)
}

/// One value of the payload, visited as the `Value` decoder visits it. At the top (`top`), a
/// map's last string `iss` is kept.
#[derive(Clone)]
struct Walk {
    /// The payload's addresses: a private key borrowed from inside them is the input's own.
    range: std::ops::Range<usize>,
    top: bool,
}

impl<'de> DeserializeSeed<'de> for Walk {
    type Value = Option<Cow<'de, str>>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk {
    type Value = Option<Cow<'de, str>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_borrowed_str<E>(self, _: &'de str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_string<E>(self, _: String) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let inner = Walk { top: false, ..self };
        while seq.next_element_seed(inner.clone())?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut iss = None;
        let inner = Walk {
            top: false,
            ..self.clone()
        };
        while let Some(is_iss) = map.next_key_seed(Key {
            range: self.range.clone(),
        })? {
            if self.top && is_iss {
                iss = map.next_value_seed(IssValue(inner.clone()))?;
            } else {
                map.next_value_seed(inner.clone())?;
            }
        }
        Ok(iss)
    }
}

/// A map key: whether it is `iss`. A private key the input itself names is refused.
struct Key {
    range: std::ops::Range<usize>,
}

impl<'de> DeserializeSeed<'de> for Key {
    type Value = bool;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<bool, D::Error> {
        de.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for Key {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map key")
    }

    fn visit_borrowed_str<E: serde::de::Error>(self, s: &'de str) -> Result<bool, E> {
        if PRIVATE_KEYS.contains(&s) && self.range.contains(&(s.as_ptr() as usize)) {
            return Err(E::custom("left to the Value decoder"));
        }
        // A private key from outside the input is serde_json's own (an arbitrary-precision
        // number's map): an ordinary key here, as the decoder reads its number back.
        Ok(s == "iss")
    }

    fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<bool, E> {
        if PRIVATE_KEYS.contains(&s) {
            return Err(E::custom("left to the Value decoder"));
        }
        Ok(s == "iss")
    }

    fn visit_string<E: serde::de::Error>(self, s: String) -> Result<bool, E> {
        self.visit_str(&s)
    }
}

/// The top-level `iss` value: kept when it is a string, walked otherwise.
struct IssValue(Walk);

impl<'de> DeserializeSeed<'de> for IssValue {
    type Value = Option<Cow<'de, str>>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Self::Value, D::Error> {
        de.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for IssValue {
    type Value = Option<Cow<'de, str>>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_borrowed_str<E>(self, s: &'de str) -> Result<Self::Value, E> {
        Ok(Some(Cow::Borrowed(s)))
    }
    fn visit_str<E>(self, s: &str) -> Result<Self::Value, E> {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: only an issuer the payload escapes is copied out, an iss no conforming issuer mints escaped"
        )]
        let iss = s.to_owned();
        Ok(Some(Cow::Owned(iss)))
    }
    fn visit_string<E>(self, s: String) -> Result<Self::Value, E> {
        Ok(Some(Cow::Owned(s)))
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
        self.0.visit_seq(seq).map(|_| None)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        self.0.visit_map(map).map(|_| None)
    }
}

#[cfg(test)]
#[path = "tests/iss_probe_tests.rs"]
mod tests;
