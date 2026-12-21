// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Subject digest validation tests: malformed or unset digests must fail closed on their own.

#[path = "../examples/oidf_conformance/subject_digest.rs"]
mod subject_digest;

use subject_digest::held_to_named;

const GOOD: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn a_subject_file_is_held_to_the_digest_the_gate_named() {
    assert_eq!(held_to_named("NAMED_SHA256", Some(GOOD), GOOD), Ok(()));
    let other = GOOD.replace('0', "1");
    let why = held_to_named("NAMED_SHA256", Some(GOOD), &other).expect_err("a different file");
    assert!(why.contains("NAMED_SHA256"), "{why}");
}

#[test]
fn an_unset_empty_or_malformed_digest_is_refused_on_its_own() {
    let upper = GOOD.to_ascii_uppercase();
    let short = &GOOD[..63];
    let long = format!("{GOOD}0");
    let spaced = format!(" {}", &GOOD[1..]);
    for (case, named) in [
        ("unset", None),
        ("empty", Some("")),
        ("short", Some(short)),
        ("long", Some(long.as_str())),
        ("upper", Some(upper.as_str())),
        ("spaced", Some(spaced.as_str())),
        (
            "not hex",
            Some("g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"),
        ),
    ] {
        // Even when the file's own digest equals what was written, a malformed name is never compared.
        let actual = named.unwrap_or("");
        let why = held_to_named("NAMED_SHA256", named, actual)
            .err()
            .unwrap_or_else(|| panic!("{case}: a malformed digest was accepted"));
        assert!(why.contains("NAMED_SHA256"), "{case}: {why}");
    }
}
