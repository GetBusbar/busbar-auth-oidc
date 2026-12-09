// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The OIDF driver holds the engine and this repository's pack to the sha256 the conformance gate names beside them
//! (`BUSBAR_CONFORMANCE_SUBJECT_SHA256`, `BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256`) before it stages anything.

use std::path::{Path, PathBuf};

/// The driver holds both files to their named digests before it stages anything.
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
