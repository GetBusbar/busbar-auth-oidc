// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Credential selectors over the shared decoder. Only field names and raw spans are held here;
//! decoded bytes belong to the caller's guarded arena. No JSON grammar or owned DOM lives here.

use std::fmt;

use busbar_plugin_abi::secure::SecureVec;
use serde::{de, Deserialize};
use sonic_rs::{
    from_slice_borrowed, from_slice_borrowed_native, BorrowedError, BorrowedRaw, JsonType,
};

#[derive(Default)]
pub(crate) struct Fields<'de> {
    object: bool,
    members: Vec<(&'de str, BorrowedRaw<'de>)>,
}

impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Object;
        impl<'de> de::Visitor<'de> for Object {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut members = Vec::new();
                while let Some(key) = map.next_key::<&'de str>()? {
                    members.push((key, map.next_value::<BorrowedRaw<'de>>()?));
                }
                Ok(Fields {
                    object: true,
                    members,
                })
            }
        }
        decoder.deserialize_map(Object)
    }
}

impl<'de> Fields<'de> {
    pub(crate) fn read(input: &'de [u8], decoded: &'de mut [u8]) -> Result<Self, BorrowedError> {
        // Complete native validation precedes any selection, even for unknown fields and scalars.
        let object = {
            let root: BorrowedRaw<'_> = from_slice_borrowed_native(input, decoded)?;
            root.kind() == JsonType::Object
        };
        if object {
            from_slice_borrowed(input, decoded)
        } else {
            Ok(Self::default())
        }
    }

    pub(crate) fn is_object(&self) -> bool {
        self.object
    }

    pub(crate) fn get(&self, key: &str) -> Option<BorrowedRaw<'de>> {
        // Native Value chooses the first decoded key, including a null or wrong-typed value.
        self.members
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, raw)| *raw)
    }
}

pub(crate) fn string(raw: BorrowedRaw<'_>) -> Option<SecureVec> {
    if raw.kind() != JsonType::String {
        return None;
    }
    let mut decoded = SecureVec::zeroed(raw.as_json().len());
    let text: &str = from_slice_borrowed(raw.as_json().as_bytes(), &mut decoded).ok()?;
    Some(SecureVec::from(text.as_bytes()))
}

pub(crate) fn text(bytes: &[u8]) -> &str {
    // All callers receive strings through the shared strict UTF decoder.
    std::str::from_utf8(bytes).expect("shared decoder returned UTF-8")
}

pub(crate) fn array_strings(raw: BorrowedRaw<'_>) -> Option<Vec<Option<SecureVec>>> {
    if raw.kind() != JsonType::Array {
        return None;
    }
    let mut decoded = SecureVec::zeroed(raw.as_json().len());
    let elements: Vec<BorrowedRaw<'_>> =
        from_slice_borrowed(raw.as_json().as_bytes(), &mut decoded).ok()?;
    Some(elements.into_iter().map(string).collect())
}

/// Policy accessors shared with the existing synthetic Value fixtures. Production implements
/// them with borrowed spans, and only final verified identity facts become ordinary Strings.
pub(crate) trait Claims {
    fn has(&self, key: &str) -> bool;
    fn is_null(&self, key: &str) -> bool;
    fn string(&self, key: &str) -> Option<SecureVec>;
    fn strings(&self, key: &str) -> Option<Vec<Option<SecureVec>>>;
    fn number(&self, key: &str, round: fn(f64) -> f64) -> Option<i64>;
    fn object_has(&self, key: &str, child: &str) -> bool;
}

impl Claims for Fields<'_> {
    fn has(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
    fn is_null(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| v.kind() == JsonType::Null)
    }
    fn string(&self, key: &str) -> Option<SecureVec> {
        string(self.get(key)?)
    }
    fn strings(&self, key: &str) -> Option<Vec<Option<SecureVec>>> {
        array_strings(self.get(key)?)
    }
    fn number(&self, key: &str, round: fn(f64) -> f64) -> Option<i64> {
        let raw = self.get(key)?;
        if raw.kind() != JsonType::Number {
            return None;
        }
        let input = raw.as_json().as_bytes();
        let mut decoded = SecureVec::zeroed(input.len());
        // Value::as_number uses Sonic's native numeric conversion too. Do not substitute
        // Rust's decimal parser or accept numeric strings through a coercing schema.
        from_slice_borrowed::<i64>(input, &mut decoded)
            .ok()
            .or_else(|| {
                from_slice_borrowed::<f64>(input, &mut decoded)
                    .ok()
                    .map(|n| round(n) as i64)
            })
    }
    fn object_has(&self, key: &str, child: &str) -> bool {
        let Some(raw) = self.get(key).filter(|v| v.kind() == JsonType::Object) else {
            return false;
        };
        let mut decoded = SecureVec::zeroed(raw.as_json().len());
        from_slice_borrowed::<Fields<'_>>(raw.as_json().as_bytes(), &mut decoded)
            .is_ok_and(|fields| fields.has(child))
    }
}

#[cfg(test)]
impl Claims for sonic_rs::Value {
    fn has(&self, key: &str) -> bool {
        use sonic_rs::JsonValueTrait;
        self.get(key).is_some()
    }
    fn is_null(&self, key: &str) -> bool {
        use sonic_rs::JsonValueTrait;
        self.get(key).is_some_and(JsonValueTrait::is_null)
    }
    fn string(&self, key: &str) -> Option<SecureVec> {
        use sonic_rs::JsonValueTrait;
        self.get(key)?
            .as_str()
            .map(|s| SecureVec::from(s.as_bytes()))
    }
    fn strings(&self, key: &str) -> Option<Vec<Option<SecureVec>>> {
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        Some(
            self.get(key)?
                .as_array()?
                .iter()
                .map(|v| v.as_str().map(|s| SecureVec::from(s.as_bytes())))
                .collect(),
        )
    }
    fn number(&self, key: &str, round: fn(f64) -> f64) -> Option<i64> {
        use sonic_rs::JsonValueTrait;
        let value = self.get(key)?;
        value
            .as_i64()
            .or_else(|| value.as_f64().map(|n| round(n) as i64))
    }
    fn object_has(&self, key: &str, child: &str) -> bool {
        use sonic_rs::JsonValueTrait;
        self.get(key).and_then(|v| v.get(child)).is_some()
    }
}
