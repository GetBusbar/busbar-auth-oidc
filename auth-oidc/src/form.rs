// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `application/x-www-form-urlencoded` bodies (RFC 6749 §3.2, appendix B) and URL query strings. Every byte
//! outside the RFC 3986 unreserved set is percent-encoded (a space as `%20`), so a value can never end a pair or
//! start another. The body is built in a zeroized buffer: it carries client secrets, assertions, subject and
//! refresh tokens and PKCE verifiers.

use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use zeroize::Zeroizing;

/// Everything but RFC 3986 `unreserved` (ALPHA / DIGIT / `-` / `.` / `_` / `~`) is encoded.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A form body or query string under construction, `name=value` pairs joined by `&`.
pub(crate) struct Form {
    out: Zeroizing<Vec<u8>>,
}

impl Form {
    pub(crate) fn new() -> Self {
        Form {
            out: Zeroizing::new(Vec::with_capacity(256)),
        }
    }

    /// One pair. `value` may be secret; it is encoded straight into the zeroized buffer.
    pub(crate) fn pair(mut self, name: &str, value: &str) -> Self {
        if !self.out.is_empty() {
            self.out.push(b'&');
        }
        extend(&mut self.out, name);
        self.out.push(b'=');
        extend(&mut self.out, value);
        self
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.out
    }

    /// The pairs as text (a query string; every byte is ASCII by construction).
    pub(crate) fn into_query(self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
}

/// Appends the encoded `text` to `out` without an intermediate `String` (a secret is never copied out).
fn extend(out: &mut Vec<u8>, text: &str) {
    for piece in utf8_percent_encode(text, COMPONENT) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// The first value of `name` in a URL query string (`a=1&b=2`, `+` = space, percent-decoded), or None. A value
/// that is not UTF-8 after decoding is treated as absent.
pub(crate) fn query_value(query: &str, name: &str) -> Option<String> {
    let query = query.strip_prefix('?').unwrap_or(query);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(k).as_deref() == Some(name))
            .then(|| decode(v))
            .flatten()
    })
}

fn decode(text: &str) -> Option<String> {
    let spaced = text.replace('+', " ");
    percent_encoding::percent_decode_str(&spaced)
        .decode_utf8()
        .ok()
        .map(|c| c.into_owned())
}
