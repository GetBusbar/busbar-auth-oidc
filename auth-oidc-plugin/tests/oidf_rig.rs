// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Contract tests for the OIDF FAPI 2.0 conformance rig configuration and isolation invariants.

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
    let mut shipped = Vec::new();
    for sources in ["auth-oidc-plugin/src", "auth-oidc/src"] {
        shipped_sources(&repo().join(sources), &mut shipped);
    }
    for expected in ["auth-oidc-plugin/src/lib.rs", "auth-oidc/src/login.rs"] {
        assert!(
            shipped.contains(&repo().join(expected)),
            "{expected} is scanned"
        );
    }
    for path in shipped {
        let text =
            std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !text.to_ascii_lowercase().contains("oidf"),
            "{} names nothing of the rig",
            path.display()
        );
    }
}

/// Every Rust source under `dir` except test modules, which never ship.
fn shipped_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .expect("a UTF-8 name");
        if path.is_dir() {
            if name != "tests" {
                shipped_sources(&path, out);
            }
        } else if name.ends_with(".rs") && name != "tests.rs" && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_oidf_oauth2_row_is_the_same_run_under_its_own_id() {
    let suites = read("testing/conformance/suites.tsv");
    let rows: Vec<&str> = suites
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    assert_eq!(
        rows,
        [
            "oidf-oauth2\tcargo run --locked -p busbar-auth-oidc-plugin --example oidf_conformance",
            "fapi2\tcargo run --locked -p busbar-auth-oidc-plugin --example oidf_conformance",
        ]
    );
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(
        driver.contains("CONFORMANCE_SUITE"),
        "the verdict names the row the gate ran (CONFORMANCE_SUITE)"
    );
    assert!(
        !driver.contains("\"suite\": \"fapi2\""),
        "the verdict does not hardcode the fapi2 row"
    );
}

#[test]
fn the_operator_header_names_the_alias_the_rig_packs_it_under() {
    let operator = read("auth-oidc-plugin/examples/oidf_operator.rs");
    assert!(
        operator.contains(r#"former_names: "oidf-operator""#),
        "the operator's typed_plugin! names former_names: \"oidf-operator\""
    );
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(
        r#""--alias",
                "oidf-operator","#
    ));
}

#[test]
fn the_subject_config_admits_the_unsigned_operator_through_allow_untrusted() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""trust": { "allow_untrusted": true }"#));
    assert!(!driver.contains("\"allow_unsigned\""));
}

#[test]
fn the_subject_signing_keys_name_the_file_source_explicitly() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""secrets": { "file": { "module": "file" } }"#));
    assert_eq!(
        driver.matches(r#""signing_key": { "file":"#).count(),
        2,
        "the issuer's and core's signing keys"
    );
}

#[test]
fn the_operator_is_an_admin_provider_not_an_operator_credential() {
    let operator = read("auth-oidc-plugin/examples/oidf_operator.rs");
    assert!(!operator.contains("Facts::OPERATOR"));
    assert!(operator.contains(r#"id.group(group)?;"#));
    assert!(operator.contains(r#"out.admit(OPERATOR, "operator", 0)"#));
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(
        r#""oidf-operator": { "module": "oidf-operator", "settings": {}, "max_admin_scope": "full" },"#
    ));
    assert!(driver.contains(r#""oidf-operator": { "operator": { "admin_scope": "full" } }"#));
}

#[test]
fn the_token_roles_are_granted_the_resource_model() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""models": { RESOURCE_MODEL: { "provider": RESOURCE_MODEL } }"#));
    assert_eq!(
        driver
            .matches(r#"{ SCOPE: { "allowed_decisions": [RESOURCE_MODEL] } }"#)
            .count(),
        2,
        "the issuer's and the oauth-resource provider's scope role"
    );
    assert!(driver.contains(r#"protocol: jev\n  base_url: \"https://127.0.0.1:9\""#));
    assert!(driver.contains(r#""providers": { RESOURCE_MODEL: { "api_key": "none" } },"#));
}

#[test]
fn each_client_registers_the_callback_forms_the_suite_sends() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(
        r#""redirect_uris": [callback, format!("{callback}?dummy1=lorem&dummy2=ipsum")],"#
    ));
}

/// Client 1 uses PS256 (RSA) so the RS256-refusal module runs instead of skipping; client 2 uses ES256.
#[test]
fn client_one_signs_with_ps256_so_the_rs256_refusal_module_runs() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""alg": "PS256""#));
    assert!(driver.contains(r#"ClientKey::Rsa(RsaKey::generate(&pki_dir, "client1", &log)?)"#));
    assert!(driver.contains(r#"ClientKey::Ec(EcKey::generate(&pki_dir, "client2", &log)?)"#));
}

#[test]
fn the_work_dir_is_exclusive_private_and_removed() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(!driver.contains("temp_dir()"), "no shared /tmp work dir");
    assert!(driver.contains("DirBuilderExt"));
    assert!(driver.contains(".mode(0o700)"));
    assert!(driver.contains("fs::remove_dir_all(&work)"));
}

#[test]
fn every_child_gets_an_explicit_minimal_environment() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert_eq!(
        driver.matches("Command::new(").count(),
        1,
        "children are built only through the env-clearing constructor"
    );
    assert!(driver.contains(".env_clear()"));
    let allow = driver
        .split("const CHILD_ENV")
        .nth(1)
        .and_then(|rest| rest.split("];").next())
        .expect("the CHILD_ENV allowlist");
    for denied in ["CI_JOB_TOKEN", "CI_", "TOKEN", "SECRET", "PASSWORD"] {
        assert!(!allow.contains(denied), "CHILD_ENV names {denied}");
    }
}

/// Only external fetchers receive proxy variables; loopback children get none so no exclusion list is needed.
#[test]
fn only_the_instrument_fetchers_get_the_proxy() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    let no_proxy = ["no", "_proxy"].concat();
    assert!(!driver.to_ascii_lowercase().contains(&no_proxy));
    let base = driver
        .split("const CHILD_ENV")
        .nth(1)
        .and_then(|rest| rest.split("];").next())
        .expect("the CHILD_ENV allowlist");
    assert!(!base.to_ascii_lowercase().contains("proxy"));
    assert!(driver.contains("fn fetcher("));
    assert!(
        !driver.contains(r#"child("git")"#),
        "git fetches through fetcher()"
    );
    assert!(driver.contains(r#"let mut cmd = fetcher("curl");"#));
}

#[test]
fn only_the_different_client_refusal_review_is_judged_against_the_spec() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    let module = driver
        .split("const SPEC_REFUSAL_MODULE: &str =")
        .nth(1)
        .and_then(|rest| rest.split(';').next())
        .expect("the SPEC_REFUSAL_MODULE constant");
    assert_eq!(
        module.trim(),
        r#""fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client""#
    );
    assert_eq!(
        driver.matches("SPEC_REFUSAL_MODULE").count(),
        3,
        "the constant, its one comparison in judge(), and its doc reference"
    );
    // Only the code of `spec_refusal` counts: its doc comment and its verdict text name the same facts.
    let refusal: String = driver
        .split("\nfn spec_refusal(")
        .nth(1)
        .and_then(|rest| rest.split("\nfn ").next())
        .expect("the spec_refusal function")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .flat_map(|line| [line, "\n"])
        .collect();
    for check in [
        r#"src == "ExpectInvalidRequestUriErrorPage""#,
        ".and_then(Value::as_u64) != Some(400)",
        r#".starts_with("text/html")"#,
        r#".contains("<code>invalid_request_uri</code>")"#,
        r#".eq_ignore_ascii_case("location")"#,
        r#"field(e, "browser") == "complete""#,
        ".and_then(Value::as_u64) == Some(400)",
        r#".contains("/callback")"#,
    ] {
        assert!(refusal.contains(check), "spec_refusal checks {check}");
    }
    assert!(!driver.contains("signoff"), "no hand-signed page hash");
}

#[test]
fn the_refusal_request_matches_client_two_exactly() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(".split(['?', '&'])"));
    assert!(driver.contains(".any(|param| param == client2)"));
}

/// JVM options after `-jar` are treated as application arguments rather than JVM flags.
#[test]
fn the_suite_servers_jvm_options_precede_the_jar() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    let option = driver
        .find(r#".arg("-Djdk.tls.maxHandshakeMessageSize=65536")"#)
        .expect("the handshake size option");
    let jar = driver.find(r#".arg("-jar")"#).expect("the -jar flag");
    assert!(option < jar, "the -D option precedes -jar");
}
