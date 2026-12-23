// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Zeroizing `application/x-www-form-urlencoded` encoder (RFC 6749 §3.2) and query decoder.

use busbar_plugin_sdk::secure::SecureVec;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};

// Encode everything outside RFC 3986 unreserved (`ALPHA / DIGIT / - / . / _ / ~`).
const COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

pub(crate) struct Form {
    out: SecureVec,
}

impl Form {
    pub(crate) fn new() -> Self {
        Form {
            out: SecureVec::new(),
        }
    }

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

    pub(crate) fn into_query(self) -> String {
        String::from_utf8_lossy(&self.out).into_owned()
    }
}

// Stream directly into `SecureVec` so secrets never pass through an unzeroized `String`.
fn extend(out: &mut SecureVec, text: &str) {
    for piece in utf8_percent_encode(text, COMPONENT) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// The first `name` value that decodes; [`is_ambiguous`] says whether it is the only one.
pub(crate) fn query_value(query: &str, name: &str) -> Option<SecureVec> {
    query_values(query, name).flatten().next()
}

/// Whether `name` is repeated or has a value that is not UTF-8. RFC 6749 §3.1 forbids repeated parameters.
pub(crate) fn is_ambiguous(query: &str, name: &str) -> bool {
    let mut values = query_values(query, name);
    matches!(values.next(), Some(None)) || values.next().is_some()
}

// Every `name` value in order, `None` for one that does not decode.
fn query_values<'a>(query: &'a str, name: &'a str) -> impl Iterator<Item = Option<SecureVec>> + 'a {
    let query = query.strip_prefix('?').unwrap_or(query);
    query.split('&').filter_map(move |pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (decode(k).as_deref() == Some(name.as_bytes())).then(|| decode(v))
    })
}

fn decode(text: &str) -> Option<SecureVec> {
    // Replace literal '+' before percent decoding: an encoded %2B must stay '+'.
    // Both stages stay guarded, including malformed UTF-8 and early returns.
    let mut spaced = SecureVec::from(text.as_bytes());
    for byte in spaced.iter_mut() {
        if *byte == b'+' {
            *byte = b' ';
        }
    }
    let mut decoded = SecureVec::new();
    for byte in percent_encoding::percent_decode(&spaced) {
        decoded.extend_from_slice(&[byte]);
    }
    std::str::from_utf8(&decoded).ok()?;
    Some(decoded)
}
