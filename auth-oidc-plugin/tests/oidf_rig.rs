// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `fapi2` conformance row runs the OIDF FAPI2 suite through the Rust driver
//! (`examples/oidf_conformance`), never a stub that reports not-run; the rig-only operator module
//! stays out of the shipped image.

use std::path::{Path, PathBuf};

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .to_path_buf()
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

#[test]
fn the_fapi2_row_runs_the_rust_driver() {
    let suites = read("testing/conformance/suites.tsv");
    let row = suites
        .lines()
        .find(|l| l.starts_with("fapi2\t"))
        .expect("suites.tsv has a fapi2 row");
    assert_eq!(
        row,
        "fapi2\tcargo run --locked -p busbar-auth-oidc-plugin --example oidf_conformance"
    );
    assert!(
        repo()
            .join("auth-oidc-plugin/examples/oidf_conformance/main.rs")
            .is_file(),
        "the driver exists"
    );
}

#[test]
fn no_not_run_stub_remains() {
    assert!(
        !repo().join("testing/conformance/oidf-fapi2.sh").exists(),
        "the not-run stub is gone"
    );
}

#[test]
fn the_subject_companions_are_provided() {
    let plugins = read("testing/conformance/plugins");
    let named: Vec<&str> = plugins
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        named,
        [
            "busbar-secret-file",
            "busbar-store-sqlite",
            "busbar-transport-http",
            "busbar-plane-decisions",
        ]
    );
}

#[test]
fn the_operator_module_is_rig_only() {
    assert!(repo()
        .join("auth-oidc-plugin/examples/oidf_operator.rs")
        .is_file());
    for shipped in ["auth-oidc-plugin/src/lib.rs", "auth-oidc/src/lib.rs"] {
        assert!(
            !read(shipped).contains("oidf"),
            "{shipped} names nothing of the rig"
        );
    }
}
