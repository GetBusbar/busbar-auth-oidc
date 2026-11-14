// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Busbar settings profile, in addition to JSON Schema 2020-12.
//! Judge only an [`instance`] of the original settings bytes: it reads every number token
//! through serde_json's typed reader, the reading a native settings parser uses, so the
//! profile and the parser judge one reading with or without `arbitrary_precision`.

use jsonschema::{Keyword, ValidationError, Validator};
use serde_json::{Map, Value};

/// The settings document as the profile judges it.
///
/// Strings, objects and arrays are serde_json's own. Each number token is read by serde_json's
/// typed reader as `u64`, else `i64`, else `f64`: the first reading a native integer field
/// accepts is the one kept, and a token no integer field accepts stays a non-integer number.
/// A `Value` parsed directly is not that reading under `arbitrary_precision` (`-0` reads as `0`).
///
/// # Errors
/// Refuses bytes serde_json refuses, and a number its typed reader cannot read.
pub fn instance(settings: &[u8]) -> serde_json::Result<Value> {
    // Well-formed JSON within serde_json's own limits; the walk below relies on it.
    serde_json::from_slice::<Value>(settings)?;
    Tokens {
        text: settings,
        at: 0,
    }
    .value()
}

/// A walk over JSON that serde_json has already accepted.
struct Tokens<'t> {
    text: &'t [u8],
    at: usize,
}

impl Tokens<'_> {
    /// The next byte after JSON whitespace.
    fn peek(&mut self) -> u8 {
        while matches!(self.text[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
        self.text[self.at]
    }

    fn value(&mut self) -> serde_json::Result<Value> {
        Ok(match self.peek() {
            b'{' => {
                self.at += 1;
                let mut object = Map::new();
                while self.peek() != b'}' {
                    let key = self.string()?;
                    self.peek();
                    self.at += 1; // `:`
                    let value = self.value()?;
                    object.insert(key, value);
                    if self.peek() == b',' {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Value::Object(object)
            }
            b'[' => {
                self.at += 1;
                let mut array = Vec::new();
                while self.peek() != b']' {
                    array.push(self.value()?);
                    if self.peek() == b',' {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Value::Array(array)
            }
            b'"' => Value::String(self.string()?),
            b't' => self.literal(Value::Bool(true), 4),
            b'f' => self.literal(Value::Bool(false), 5),
            b'n' => self.literal(Value::Null, 4),
            _ => self.number()?,
        })
    }

    fn literal(&mut self, value: Value, len: usize) -> Value {
        self.at += len;
        value
    }

    fn string(&mut self) -> serde_json::Result<String> {
        let start = self.at;
        self.at += 1;
        while self.text[self.at] != b'"' {
            self.at += if self.text[self.at] == b'\\' { 2 } else { 1 };
        }
        self.at += 1;
        serde_json::from_slice(&self.text[start..self.at])
    }

    fn number(&mut self) -> serde_json::Result<Value> {
        let start = self.at;
        while self
            .text
            .get(self.at)
            .is_some_and(|&b| matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
        {
            self.at += 1;
        }
        let token = &self.text[start..self.at];
        if let Ok(unsigned) = serde_json::from_slice::<u64>(token) {
            return Ok(Value::from(unsigned));
        }
        if let Ok(signed) = serde_json::from_slice::<i64>(token) {
            return Ok(Value::from(signed));
        }
        // serde_json's typed reader yields only finite values, so this is always a number.
        serde_json::from_slice::<f64>(token).map(Value::from)
    }
}

struct IntegerToken {
    signed: bool,
    nullable: bool,
}

impl<'i> Keyword<'i> for IntegerToken {
    fn validate(&self, instance: &'i Value) -> Result<(), ValidationError<'i>> {
        if self.is_valid(instance) {
            Ok(())
        } else {
            Err(ValidationError::custom("expected a Busbar integer token"))
        }
    }

    fn is_valid(&self, instance: &'i Value) -> bool {
        if instance.is_null() && self.nullable {
            return true;
        }
        if self.signed {
            instance.as_i64().is_some()
        } else {
            instance.as_u64().is_some()
        }
    }
}

/// Compile standard JSON Schema and, when declared, Busbar's integer-token profile.
///
/// # Errors
/// Refuses an unknown profile, a malformed keyword, or an invalid JSON Schema.
pub fn validator(schema: &Value) -> Result<Validator, ValidationError<'_>> {
    let profile = match schema.get("x-busbar-settings-profile") {
        None => false,
        Some(value) if value.as_str() == Some("integer-token-v1") => true,
        Some(_) => return Err(ValidationError::schema("unknown Busbar settings profile")),
    };
    jsonschema::options()
        .with_keyword("x-busbar-integer-token", move |parent, value, _| {
            if !profile {
                return Err(ValidationError::schema(
                    "x-busbar-integer-token requires integer-token-v1 settings profile",
                ));
            }
            let nullable = match parent.get("type") {
                Some(Value::String(kind)) if kind == "integer" => false,
                Some(Value::Array(kinds))
                    if kinds.iter().any(|kind| kind.as_str() == Some("integer"))
                        && kinds
                            .iter()
                            .all(|kind| matches!(kind.as_str(), Some("integer" | "null"))) =>
                {
                    kinds.iter().any(|kind| kind.as_str() == Some("null"))
                }
                _ => {
                    return Err(ValidationError::schema(
                        "x-busbar-integer-token requires integer or integer/null type",
                    ))
                }
            };
            let signed = match value.as_str() {
                Some("signed") => true,
                Some("unsigned") => false,
                _ => {
                    return Err(ValidationError::schema(
                        "x-busbar-integer-token must be signed or unsigned",
                    ));
                }
            };
            Ok(Box::new(IntegerToken { signed, nullable }))
        })
        .build(schema)
}

#[cfg(test)]
#[path = "integer_token_tests.rs"]
mod tests;
