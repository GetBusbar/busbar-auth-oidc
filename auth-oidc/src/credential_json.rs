// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Credential selectors over the shared decoder. Only field names and raw spans are held here; a decoded
//! credential string goes into a wiped buffer. No JSON grammar or owned DOM lives here.

use std::borrow::Cow;
use std::fmt;
use std::ops::Deref;

use busbar_plugin_sdk::secure::SecureVec;
use serde::{de, Deserialize};
use sonic_rs::{JsonType, LazyValue};

/// A member's raw JSON span: its kind and its exact original text, quotes and escapes included.
pub(crate) trait Raw {
    /// The token kind, read from the span without decoding it.
    fn kind(&self) -> JsonType;
    /// The exact original JSON token, not decoded string contents.
    fn as_json(&self) -> &str;
}

impl Raw for LazyValue<'_> {
    fn kind(&self) -> JsonType {
        sonic_rs::JsonValueTrait::get_type(self)
    }
    fn as_json(&self) -> &str {
        self.as_raw_str()
    }
}

/// A member name: the document's own bytes when it holds no escape, else its decoded text.
struct Name<'de>(Cow<'de, str>);

impl<'de> Deserialize<'de> for Name<'de> {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Key;
        impl<'de> de::Visitor<'de> for Key {
            type Value = Name<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a member name")
            }
            fn visit_borrowed_str<E: de::Error>(self, name: &'de str) -> Result<Name<'de>, E> {
                Ok(Name(Cow::Borrowed(name)))
            }
            fn visit_str<E: de::Error>(self, name: &str) -> Result<Name<'de>, E> {
                Ok(Name(Cow::Owned(String::from(name))))
            }
        }
        decoder.deserialize_str(Key)
    }
}

/// A decoded JSON string, written straight into a wiped buffer.
struct Wiped(SecureVec);

impl<'de> Deserialize<'de> for Wiped {
    fn deserialize<D: de::Deserializer<'de>>(decoder: D) -> Result<Self, D::Error> {
        struct Str;
        impl de::Visitor<'_> for Str {
            type Value = Wiped;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON string")
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Wiped, E> {
                Ok(Wiped(SecureVec::from(text.as_bytes())))
            }
        }
        decoder.deserialize_str(Str)
    }
}

#[derive(Default)]
pub(crate) struct Fields<'de> {
    object: bool,
    members: Vec<(Name<'de>, LazyValue<'de>)>,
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
                // Room for eight members at once: a first push took room for four, and a fifth copied them.
                let mut members = Vec::with_capacity(map.size_hint().unwrap_or(8));
                while let Some(key) = map.next_key::<Name<'de>>()? {
                    members.push((key, map.next_value::<LazyValue<'de>>()?));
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
    /// Read fields in document order, so the first match has the native JSON selection behavior.
    pub(crate) fn read(input: &'de [u8]) -> Result<Self, sonic_rs::Error> {
        // Complete native validation (the whole document parses as a native `Value`) precedes any selection, even
        // for unknown fields and scalars. A valid document whose first byte after JSON whitespace is `{` is an
        // object; any other valid one has no members.
        sonic_rs::from_slice::<sonic_rs::Value>(input)?;
        let first = input
            .iter()
            .find(|b| !matches!(**b, b' ' | b'\t' | b'\n' | b'\r'));
        if first == Some(&b'{') {
            sonic_rs::from_slice(input)
        } else {
            Ok(Self::default())
        }
    }

    /// Select the last occurrence of each top-level name in JWT claims and JOSE headers
    /// (RFC 7519 §4 and RFC 7515 §4).
    pub(crate) fn read_jwt(input: &'de [u8]) -> Result<Self, sonic_rs::Error> {
        let mut fields = Self::read(input)?;
        fields.members.reverse();
        Ok(fields)
    }

    pub(crate) fn is_object(&self) -> bool {
        self.object
    }

    pub(crate) fn get(&self, key: &str) -> Option<&LazyValue<'de>> {
        // The reader orders the members. Select before interpreting the value's type.
        self.members
            .iter()
            .find(|(name, _)| name.0 == key)
            .map(|(_, raw)| raw)
    }
}

/// A string value of a validated document: the document's own bytes when the value holds no escape (no copy is
/// made), else the decoded text in a wiped buffer.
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
    /// The text in a wiped buffer of its own.
    pub(crate) fn into_wiped(self) -> SecureVec {
        match self {
            Text::Plain(plain) => SecureVec::from(plain.as_bytes()),
            Text::Decoded(bytes) => bytes,
        }
    }
}

/// The string `raw` is, `None` when it is not one. `raw` is a span of a document [`Fields::read`] validated, so a
/// string holding no backslash is its own text between the quotes.
pub(crate) fn string<'a>(raw: &'a LazyValue<'_>) -> Option<Text<'a>> {
    if raw.kind() != JsonType::String {
        return None;
    }
    let json = raw.as_json();
    let plain = json.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
    if let Some(plain) = plain.filter(|s| !s.contains('\\')) {
        return Some(Text::Plain(plain));
    }
    let Wiped(text) = sonic_rs::from_slice(json.as_bytes()).ok()?;
    Some(Text::Decoded(text))
}

pub(crate) fn text(bytes: &[u8]) -> &str {
    // All callers receive strings through the shared strict UTF decoder.
    std::str::from_utf8(bytes).expect("shared decoder returned UTF-8")
}

/// Hands `each` every element of the array `raw` is, in order: its text, or `None` for one that is not a string.
/// `false` when `raw` is not an array.
pub(crate) fn each_string(raw: &LazyValue<'_>, each: &mut dyn FnMut(Option<&str>)) -> bool {
    if raw.kind() != JsonType::Array {
        return false;
    }
    let Ok(elements) = sonic_rs::from_slice::<Vec<LazyValue<'_>>>(raw.as_json().as_bytes()) else {
        return false;
    };
    for element in elements {
        each(string(&element).as_deref());
    }
    true
}

/// Policy accessors shared with the existing synthetic Value fixtures. Production implements
/// them with borrowed spans, and only final verified identity facts become ordinary Strings.
pub(crate) trait Claims {
    fn has(&self, key: &str) -> bool;
    fn is_null(&self, key: &str) -> bool;
    fn is_true(&self, key: &str) -> bool;
    fn is_number(&self, key: &str) -> bool;
    fn string(&self, key: &str) -> Option<Text<'_>>;
    /// [`each_string`] over the array at `key`; `false` when `key` is absent or not an array.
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
        // Value::as_number uses Sonic's native numeric conversion too. Do not substitute
        // Rust's decimal parser or accept numeric strings through a coercing schema.
        sonic_rs::from_slice::<i64>(input).ok().or_else(|| {
            sonic_rs::from_slice::<f64>(input)
                .ok()
                .map(|n| round(n) as i64)
        })
    }
    fn object_has(&self, key: &str, child: &str) -> bool {
        let Some(raw) = self.get(key).filter(|v| v.kind() == JsonType::Object) else {
            return false;
        };
        sonic_rs::from_slice::<Fields<'_>>(raw.as_json().as_bytes())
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
