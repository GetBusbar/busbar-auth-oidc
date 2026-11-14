// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The probe routes every payload as decoding it into a `Value` and reading its `iss` did.

use super::*;
use crate::{routed, untrusted, Routed};
use serde_json::Value;

const ISSUER: &str = "https://idp.example/v2.0";

/// Issuer routing as it was: the payload decoded as a `Value`, its `iss` read.
fn by_value(payload: &[u8], issuer: &str) -> Option<String> {
    let claims = serde_json::from_slice::<Value>(payload).ok();
    match claims
        .as_ref()
        .and_then(|c| c.get("iss"))
        .and_then(Value::as_str)
    {
        Some(iss) if iss == issuer => None,
        Some(iss) => Some(untrusted(iss)),
        None => Some("<none>".to_string()),
    }
}

/// [`routed`]'s answer in [`by_value`]'s terms, checking an `Ours` carries the payload's claims.
fn by_probe(payload: &[u8], issuer: &str) -> Option<String> {
    match routed(payload, issuer) {
        Routed::Ours(claims) => {
            assert_eq!(
                Some(claims),
                serde_json::from_slice::<Value>(payload).ok(),
                "{:?}",
                String::from_utf8_lossy(payload)
            );
            None
        }
        Routed::Foreign(other) => Some(other.to_string()),
    }
}

fn same(payload: &[u8]) {
    assert_eq!(
        by_probe(payload, ISSUER),
        by_value(payload, ISSUER),
        "{:?}",
        String::from_utf8_lossy(payload)
    );
}

#[test]
fn every_shape_routes_as_the_value_decoder_routed_it() {
    let deep_ok = format!(
        r#"{{"iss":"{ISSUER}","x":{}0{}}}"#,
        "[".repeat(100),
        "]".repeat(100)
    );
    let deep_bad = format!(
        r#"{{"iss":"other","x":{}0{}}}"#,
        "[".repeat(200),
        "]".repeat(200)
    );
    let deep_obj = format!(
        r#"{{"iss":"other","x":{}1{}}}"#,
        r#"{"a":"#.repeat(130),
        "}".repeat(130)
    );
    let long = "é".repeat(100);
    let corpus: Vec<Vec<u8>> = [
        format!(r#"{{"iss":"{ISSUER}","sub":"s"}}"#),
        r#"{"iss":"https://other.example","sub":"s"}"#.to_string(),
        format!(r#"{{"iss":"https://other.example","iss":"{ISSUER}"}}"#),
        format!(r#"{{"iss":"{ISSUER}","iss":"https://other.example"}}"#),
        format!(r#"{{"iss":"{ISSUER}","iss":7}}"#),
        format!(r#"{{"iss":7,"iss":"{ISSUER}"}}"#),
        r#"{"iss":null}"#.to_string(),
        r#"{"iss":["a"]}"#.to_string(),
        r#"{"iss":{"iss":"a"}}"#.to_string(),
        r#"{"nested":{"iss":"https://other.example"}}"#.to_string(),
        r#"{"sub":"s"}"#.to_string(),
        "{}".to_string(),
        "[]".to_string(),
        format!(r#"["{ISSUER}"]"#),
        format!(r#""{ISSUER}""#),
        "42".to_string(),
        "null".to_string(),
        String::new(),
        " ".to_string(),
        r#"{"iss":"a"} trailing"#.to_string(),
        r#"{"iss":"a"}  "#.to_string(),
        r#"{"iss":"a",}"#.to_string(),
        r#"{"iss":"a""#.to_string(),
        r#"{"iss":"a","n":1e400}"#.to_string(),
        r#"{"iss":"a","n":-1e400}"#.to_string(),
        r#"{"iss":"a","n":18446744073709551616}"#.to_string(),
        r#"{"iss":"a","n":-0}"#.to_string(),
        r#"{"iss":"a","n":1.5e-400}"#.to_string(),
        r#"{"iss":"a","n":01}"#.to_string(),
        r#"{"iss":"a","n":1.}"#.to_string(),
        r#"{"iss":"a","s":"\ud800"}"#.to_string(),
        r#"{"iss":"a","s":"\ud83d\ude00"}"#.to_string(),
        r#"{"iss":"\ud800"}"#.to_string(),
        r#"{"iss":"a","s":"\q"}"#.to_string(),
        "{\"iss\":\"a\",\"s\":\"tab\there\"}".to_string(),
        r#"{"\u0069ss":"https://other.example"}"#.to_string(),
        format!(r#"{{"\u0069ss":"{ISSUER}"}}"#),
        r#"{"iss":"https:\/\/other.example\n"}"#.to_string(),
        format!(r#"{{"iss":"{}"}}"#, ISSUER.replace('/', "\\/")),
        format!(r#"{{"iss":"{long}"}}"#),
        format!(r#"{{"iss":"{}"}}"#, "x".repeat(200)),
        r#"{"$serde_json::private::Number":"1"}"#.to_string(),
        r#"{"$serde_json::private::RawValue":"{}"}"#.to_string(),
        r#"{"iss":"a","$serde_json::private::RawValue":"{}"}"#.to_string(),
        r#"{"x":{"$serde_json::private::RawValue":"{\"iss\":1}"},"iss":"a"}"#.to_string(),
        r#"{"\u0024serde_json::private::RawValue":"{}","iss":"a"}"#.to_string(),
        r#"{"x":{"$serde_json::private::RawValue":"not json"},"iss":"a"}"#.to_string(),
        r#"{"$serde_json::private::RawValue":"[1]","iss":"a"}"#.to_string(),
        r#"{"\u0024serde_json::private::RawValue":"[1]","iss":"a"}"#.to_string(),
        r#"{"iss":"a","x":true,"y":false,"z":null,"w":[1,2.5,-3,"s",{}]}"#.to_string(),
        deep_ok,
        deep_bad,
        deep_obj,
    ]
    .into_iter()
    .map(String::into_bytes)
    .chain([
        b"{\"iss\":\"a\",\"s\":\"\xff\"}".to_vec(),
        b"{\"iss\":\"\xc3\x28\"}".to_vec(),
        b"{\"iss\":\"a\"}\x00".to_vec(),
        b"\xef\xbb\xbf{\"iss\":\"a\"}".to_vec(),
    ])
    .collect();
    for payload in &corpus {
        same(payload);
    }
}

/// Every short document over an alphabet of JSON's structural bytes, quotes, escapes, digits and
/// both issuers' first bytes: what a hand-written corpus would miss.
#[test]
fn generated_payloads_route_as_the_value_decoder_routed_them() {
    let pieces: &[&str] = &[
        "{",
        "}",
        "[",
        "]",
        ",",
        ":",
        "\"iss\"",
        "\"a\"",
        "\"https://idp.example/v2.0\"",
        "1",
        "-",
        "e9",
        "1e999",
        "null",
        "\\",
        "\"",
        " ",
        "\"$serde_json::private::RawValue\"",
        "\"\\u0069ss\"",
        "\"\\ud800\"",
    ];
    // Breadth first: every document of up to four pieces, then some of five.
    let mut seen = 0_usize;
    let mut queue = std::collections::VecDeque::from([String::new()]);
    while let Some(doc) = queue.pop_front() {
        same(doc.as_bytes());
        seen += 1;
        if seen > 250_000 {
            break;
        }
        for p in pieces {
            queue.push_back(format!("{doc}{p}"));
        }
    }
    assert!(seen > 168_000, "{seen}");
    // And the shapes a token carries, whole.
    for iss in [ISSUER, "https://other.example", ""] {
        for extra in ["", r#","aud":["a","b"],"exp":1.5,"roles":{"r":[null]}"#] {
            same(format!(r#"{{"sub":"s","iss":"{iss}"{extra}}}"#).as_bytes());
        }
    }
}

#[test]
fn a_foreign_issuer_is_read_in_place() {
    let payload = br#"{"sub":"s","iss":"https://other.example","n":[1,{"a":2}]}"#;
    match iss(payload) {
        Some(Some(std::borrow::Cow::Borrowed(iss))) => assert_eq!(iss, "https://other.example"),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        iss(br#"{"iss":"a\nb"}"#),
        Some(Some(std::borrow::Cow::Owned(_)))
    ));
    assert!(iss(br#"{"$serde_json::private::RawValue":"1"}"#).is_none());
}
