// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Credential selectors over the shared decoder. Only field names and raw spans are held here;
//! decoded bytes belong to the caller's guarded arena. No JSON grammar or owned DOM lives here.

use std::fmt;
use std::ops::Deref;

use busbar_plugin_sdk::json::{
    from_slice_borrowed, from_slice_borrowed_native, BorrowedError, BorrowedRaw, JsonType,
};
use busbar_plugin_sdk::secure::SecureVec;
use serde::{de, Deserialize};

/// Stack scratch size for typical JWT payloads; larger inputs spill to [`SecureVec`].
pub(crate) const INLINE_JWT_SCRATCH: usize = 2048;

/// Zeroizing decode scratch: inline up to `N` bytes on the stack, else spilled to [`SecureVec`].
pub(crate) struct Scratch<const N: usize> {
    inline: [u8; N],
    used: usize,
    spill: SecureVec,
}

impl<const N: usize> Scratch<N> {
    pub(crate) fn zeroed(len: usize) -> Self {
        if len <= N {
            Self {
                inline: [0; N],
                used: len,
                spill: SecureVec::new(),
            }
        } else {
            Self {
                inline: [0; N],
                used: 0,
                spill: SecureVec::zeroed(len),
            }
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.spill.is_empty() {
            &mut self.inline[..self.used]
        } else {
            &mut self.spill
        }
    }

    #[cfg(test)]
    pub(crate) fn is_inline(&self) -> bool {
        self.spill.is_empty()
    }
}

impl<const N: usize> Drop for Scratch<N> {
    fn drop(&mut self) {
        if self.used != 0 {
            self.inline[..self.used].fill(0);
            std::hint::black_box(&self.inline[..self.used]);
        }
    }
}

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
                // Pre-size for typical JWT claim counts to avoid the 4 -> 8 growth reallocation.
                let mut members = Vec::with_capacity(map.size_hint().unwrap_or(8));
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
    /// Validate the full JSON document natively and read top-level object members in document order.
    pub(crate) fn read(input: &'de [u8], decoded: &'de mut [u8]) -> Result<Self, BorrowedError> {
        let first = input
            .iter()
            .find(|b| !matches!(**b, b' ' | b'\t' | b'\n' | b'\r'));
        if first == Some(&b'{') {
            from_slice_borrowed_native(input, decoded)
        } else {
            from_slice_borrowed_native::<BorrowedRaw<'_>>(input, decoded).map(|_| Self::default())
        }
    }

    /// Read top-level members in reverse order so `get` selects the last occurrence (RFC 7519 §4, RFC 7515 §4),
    /// as common JSON parsers do. The token endpoint's answers are read the same way.
    pub(crate) fn read_jwt(
        input: &'de [u8],
        decoded: &'de mut [u8],
    ) -> Result<Self, BorrowedError> {
        let mut fields = Self::read(input, decoded)?;
        fields.members.reverse();
        Ok(fields)
    }

    pub(crate) fn is_object(&self) -> bool {
        self.object
    }

    pub(crate) fn get(&self, key: &str) -> Option<BorrowedRaw<'de>> {
        self.members
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, raw)| *raw)
    }
}

/// Borrowed unescaped JSON string, or unescaped copy in a zeroizing buffer.
pub(crate) enum Text<'a> {
    Plain(&'a str),
    Decoded(SecureVec),
}

impl Deref for Text<'_> {
    type Target = str;
    fn deref(&self) -> &str {
        match self {
            Text::Plain(plain) => plain,
            Text::Decoded(bytes) => text(bytes),
        }
    }
}

impl Text<'_> {
    pub(crate) fn into_wiped(self) -> SecureVec {
        match self {
            Text::Plain(plain) => SecureVec::from(plain.as_bytes()),
            Text::Decoded(bytes) => bytes,
        }
    }
}

pub(crate) fn string(raw: BorrowedRaw<'_>) -> Option<Text<'_>> {
    string_token(raw.as_json())
}

// `json` is one validated token; any kind but a string is `None`.
fn string_token(json: &str) -> Option<Text<'_>> {
    let body = json.strip_prefix('"')?;
    let plain = body.strip_suffix('"');
    if let Some(plain) = plain.filter(|s| !s.contains('\\')) {
        return Some(Text::Plain(plain));
    }
    let mut decoded = SecureVec::zeroed(json.len());
    let text: &str = from_slice_borrowed(json.as_bytes(), &mut decoded).ok()?;
    Some(Text::Decoded(SecureVec::from(text.as_bytes())))
}

pub(crate) fn text(bytes: &[u8]) -> &str {
    // All callers receive strings through the shared strict UTF decoder.
    std::str::from_utf8(bytes).expect("shared decoder returned UTF-8")
}

/// Hand each element of an array to `each`, `None` for one that is not a string. `false` when `raw` is no array.
pub(crate) fn each_string(raw: BorrowedRaw<'_>, each: &mut dyn FnMut(Option<&str>)) -> bool {
    if raw.kind() != JsonType::Array {
        return false;
    }
    // The lazy iterator lends one raw span of the validated token at a time, so no list of elements is built.
    for element in sonic_rs::to_array_iter(raw.as_json()) {
        let Ok(element) = element else {
            return false;
        };
        each(string_token(element.as_raw_str()).as_deref());
    }
    true
}

pub(crate) trait Claims {
    fn has(&self, key: &str) -> bool;
    fn is_null(&self, key: &str) -> bool;
    fn is_true(&self, key: &str) -> bool;
    fn is_number(&self, key: &str) -> bool;
    fn string(&self, key: &str) -> Option<Text<'_>>;
    fn strings(&self, key: &str, each: &mut dyn FnMut(Option<&str>)) -> bool;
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
    fn is_true(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| v.as_json() == "true")
    }
    fn is_number(&self, key: &str) -> bool {
        self.get(key).is_some_and(|v| v.kind() == JsonType::Number)
    }
    fn string(&self, key: &str) -> Option<Text<'_>> {
        string(self.get(key)?)
    }
    fn strings(&self, key: &str, each: &mut dyn FnMut(Option<&str>)) -> bool {
        self.get(key).is_some_and(|raw| each_string(raw, each))
    }
    fn number(&self, key: &str, round: fn(f64) -> f64) -> Option<i64> {
        let raw = self.get(key)?;
        if raw.kind() != JsonType::Number {
            return None;
        }
        let input = raw.as_json().as_bytes();
        // Use stack scratch for normal NumericDate lengths; spill only for unusually long numbers.
        let (mut short, mut long) = ([0u8; 32], Vec::new());
        let decoded: &mut [u8] = match short.get_mut(..input.len()) {
            Some(scratch) => scratch,
            None => {
                long.resize(input.len(), 0);
                &mut long
            }
        };
        // Match Sonic's native numeric parsing (no decimal fallback or string coercion).
        from_slice_borrowed::<i64>(input, decoded).ok().or_else(|| {
            from_slice_borrowed::<f64>(input, decoded)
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
    fn is_true(&self, key: &str) -> bool {
        use sonic_rs::JsonValueTrait;
        self.get(key).and_then(JsonValueTrait::as_bool) == Some(true)
    }
    fn is_number(&self, key: &str) -> bool {
        use sonic_rs::JsonValueTrait;
        self.get(key).is_some_and(JsonValueTrait::is_number)
    }
    fn string(&self, key: &str) -> Option<Text<'_>> {
        use sonic_rs::JsonValueTrait;
        self.get(key)?.as_str().map(Text::Plain)
    }
    fn strings(&self, key: &str, each: &mut dyn FnMut(Option<&str>)) -> bool {
        use sonic_rs::{JsonContainerTrait, JsonValueTrait};
        let Some(list) = self.get(key).and_then(|v| v.as_array()) else {
            return false;
        };
        list.iter().for_each(|v| each(v.as_str()));
        true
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
