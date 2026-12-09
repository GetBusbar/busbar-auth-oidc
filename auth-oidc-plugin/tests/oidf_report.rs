// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OIDF driver's verdict is the suite's own results, read from the driver's source. These are the old shell rig's
//! report properties (old rollup 6d27377), pinned on the Rust driver (`examples/oidf_conformance`):
//! - every planned module keeps the status and result the suite exported, and a module missing from the export is a
//!   row of its own (NO-EXPORT), never dropped;
//! - only FINISHED/PASSED counts as passed: FAILED, WARNING, REVIEW, SKIPPED, INTERRUPTED and NO-EXPORT are not;
//! - the subject's verdict depends on its own modules only: no control leg takes part (both are not-run).

use std::path::PathBuf;

fn driver() -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/oidf_conformance/main.rs"),
    )
    .expect("the driver")
}

/// The body of `fn <name>(`, up to the next top-level `fn `.
fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let start = source
        .find(&format!("\nfn {name}("))
        .unwrap_or_else(|| panic!("the driver has fn {name}"));
    let rest = &source[start + 1..];
    let end = rest[3..].find("\nfn ").map_or(rest.len(), |at| at + 3);
    &rest[..end]
}

#[test]
fn every_planned_module_keeps_the_suites_own_result_and_a_missing_one_is_a_row() {
    let source = driver();
    let judge = body(&source, "judge");
    assert!(judge.contains("for module in planned"), "{judge}");
    assert!(
        judge.contains("\"NO-EXPORT\""),
        "a missing module is a row of its own"
    );
    assert!(judge.contains("text(\"/testInfo/status\")"));
    assert!(judge.contains("text(\"/testInfo/result\")"));
    // The one rewrite of a result is the owner's spec-refusal ruling, for one named module's REVIEW.
    assert_eq!(judge.matches("\"PASSED\"").count(), 1, "{judge}");
    assert!(judge.contains(
        "module == SPEC_REFUSAL_MODULE && status == \"FINISHED\" && result == \"REVIEW\""
    ));
}

#[test]
fn only_finished_and_passed_counts_as_passed() {
    let source = driver();
    let report = body(&source, "report");
    assert!(report.contains(".filter(|r| r.status == \"FINISHED\" && r.result == \"PASSED\")"));
    assert!(report.contains("\"failed\": total - passed - skipped"));
    let main = body(&source, "main");
    assert!(main.contains(".filter(|r| !(r.status == \"FINISHED\" && r.result == \"PASSED\"))"));
    assert!(main.contains("let pass = bad.is_empty() && !ran.rows.is_empty();"));
}

#[test]
fn the_subject_verdict_takes_no_control_into_account() {
    let source = driver();
    let report = body(&source, "report");
    assert!(report.contains(
        "\"controls\": { \"control\": \"not-run\", \"negative_control\": \"not-run\", \"baseline\": Value::Null }"
    ));
    let main = body(&source, "main");
    assert!(!main.contains("control"), "the verdict reads no control");
}
