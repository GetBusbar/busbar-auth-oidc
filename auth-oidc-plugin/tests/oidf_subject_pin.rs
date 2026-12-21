// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Subject staging and SHA-256 pinning tests for the OIDF conformance driver.

use std::path::{Path, PathBuf};

#[test]
fn the_driver_holds_the_engine_and_the_pack_to_their_named_digests() {
    let driver = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(Path::new("examples/oidf_conformance/main.rs")),
    )
    .expect("the driver");
    let boot = driver
        .split("fn boot_subject(")
        .nth(1)
        .and_then(|rest| rest.split("for companion in COMPANIONS").next())
        .expect("boot_subject stages the subject before its companions");
    for var in [
        "\"BUSBAR_CONFORMANCE_SUBJECT_SHA256\"",
        "\"BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256\"",
    ] {
        assert!(boot.contains(var), "boot_subject does not read {var}");
    }
    assert_eq!(
        boot.matches("held_to_named(").count(),
        2,
        "both files are held to their digest"
    );
}

/// Copy into private stage before hashing and executing to prevent TOCTOU swap on the runner path.
#[test]
fn the_engine_is_copied_into_the_stage_then_hashed_and_run() {
    let driver = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(Path::new("examples/oidf_conformance/main.rs")),
    )
    .expect("the driver");
    let boot = driver
        .split("fn boot_subject(")
        .nth(1)
        .and_then(|rest| rest.split("\nfn ").next())
        .expect("boot_subject");
    let copy = boot
        .find("fs::copy(named(\"BUSBAR_CONFORMANCE_SUBJECT\")?, &bin)")
        .expect("the engine is copied into the stage");
    let hash = boot
        .find("&sha256_file(&bin)?")
        .expect("the staged copy is hashed");
    let run = boot.find("child(&bin)").expect("the staged copy is run");
    assert!(copy < hash && hash < run, "copy, then hash, then run");
    assert!(
        !boot.contains("let bin = named(\"BUSBAR_CONFORMANCE_SUBJECT\")"),
        "the gate's file itself is never the one run"
    );
}
