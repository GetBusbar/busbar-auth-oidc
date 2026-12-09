// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OIDF driver boots only the subject the gate named: the engine binary and this repository's pack are each held
//! to the sha256 the conformance gate exports beside them (`BUSBAR_CONFORMANCE_SUBJECT_SHA256`,
//! `BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256`). A digest that is unset, empty or not 64 lowercase hex digits is refused
//! on its own, so one malformed name can never let the other file vouch for the run (the shell rig's GNU
//! `sha256sum -c` skipped such a line and passed on the other, old rollup 005de5c).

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
