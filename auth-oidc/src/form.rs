// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `application/x-www-form-urlencoded` bodies (RFC 6749 §3.2, appendix B) and URL query strings. Every byte
//! outside the RFC 3986 unreserved set is percent-encoded (a space as `%20`), so a value can never end a pair or
//! start another. The body is built in a zeroized buffer: it carries client secrets, assertions, subject and
//! refresh tokens and PKCE verifiers.

use busbar_plugin_abi::secure::SecureVec;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

/// Everything but RFC 3986 `unreserved` (ALPHA / DIGIT / `-` / `.` / `_` / `~`) is encoded.
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A form body or query string under construction, `name=value` pairs joined by `&`.
pub(crate) struct Form {
    out: SecureVec,
}

impl Form {
    pub(crate) fn new() -> Self {
        Form {
            out: SecureVec::new(),
        }
    }

    /// One pair. `value` may be secret; it is encoded straight into the zeroized buffer.
    pub(crate) fn pair(mut self, name: &str, value: &str) -> Self {
        if !self.out.is_empty() {
            self.out.extend_from_slice(b"&");
        }
        extend(&mut self.out, name);
        self.out.extend_from_slice(b"=");
        extend(&mut self.out, value);
        self
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.out
    }

    /// The pairs as text (a query string; every byte is ASCII by construction).
    pub(crate) fn as_query(&self) -> &str {
        std::str::from_utf8(&self.out).expect("percent-encoded ASCII form")
    }
}

/// Appends the encoded `text` to `out` without an intermediate `String` (a secret is never copied out).
fn extend(out: &mut SecureVec, text: &str) {
    for piece in utf8_percent_encode(text, COMPONENT) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// The first value of `name` in a URL query string (`a=1&b=2`, `+` = space, percent-decoded), or None. A value
/// that is not UTF-8 after decoding is treated as absent.
pub(crate) fn query_value(query: &str, name: &str) -> Option<SecureVec> {
    let query = query.strip_prefix('?').unwrap_or(query);
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let matches = if k.contains(['%', '+']) {
            decode(k).as_deref() == Some(name.as_bytes())
        } else {
            k == name
        };
        matches.then(|| decode(v)).flatten()
    })
}

fn decode(text: &str) -> Option<SecureVec> {
    // Replace literal '+' before percent decoding: an encoded %2B must stay '+'.
    // Both stages stay guarded, including malformed UTF-8 and early returns.
    if !text.contains('%') {
        let mut decoded = SecureVec::from(text.as_bytes());
        replace_plus(&mut decoded);
        return Some(decoded);
    }
    let spaced = text.contains('+').then(|| {
        let mut bytes = SecureVec::from(text.as_bytes());
        replace_plus(&mut bytes);
        bytes
    });
    let encoded = spaced.as_deref().unwrap_or(text.as_bytes());
    let mut decoded = SecureVec::zeroed(encoded.len());
    let mut len = 0;
    for (offset, byte) in percent_encoding::percent_decode(encoded).enumerate() {
        decoded[offset] = byte;
        len = offset + 1;
    }
    decoded.truncate(len);
    std::str::from_utf8(&decoded).ok()?;
    Some(decoded)
}

fn replace_plus(bytes: &mut [u8]) {
    for byte in bytes {
        if *byte == b'+' {
            *byte = b' ';
        }
    }
}
