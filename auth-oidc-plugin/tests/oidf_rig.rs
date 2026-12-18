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

/// The site's auth-oidc source declares the rows `oidf-oauth2` and `fapi2` (marketing
/// `ci/conformance-sources.json`), and the signoff reads `oidf-oauth2` from this record: both rows
/// run the same plan through the same driver, and each verdict names its own row.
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

/// The packer admits `--alias oidf-operator` only when the operator's native header lists it once in
/// its former_names (plugin-loader pack_native); p100745 refused the pack without it.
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

/// engine-green's `plugins.trust` (busbar-kernel PluginsTrustCfg, deny_unknown_fields) has
/// `publishers` and `allow_untrusted`; p100776's subject refused `allow_unsigned` (BUSBAR-9007).
#[test]
fn the_subject_config_admits_the_unsigned_operator_through_allow_untrusted() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""trust": { "allow_untrusted": true }"#));
    assert!(!driver.contains("\"allow_unsigned\""));
}

/// engine-green retired the built-in `{file: …}` secret-reference sugar (busbar-contract secret_ref:
/// "shorthand requires an admitted source declaration"): a signing key names its source as
/// `{module: "file", settings: {path: …}}`. p100799's subject exited BUSBAR-3129 on `issuer`.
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

/// 1.6.0 takes the operator statement from first-party plugins only, and the rig's operator is
/// unsigned: it states no operator credential and is an ordinary admin provider instead, its
/// `operator` group bound to `admin_scope: full` under a `max_admin_scope: full` ceiling (which also
/// gives `keys` in auth.chain an admin able to mint). p100818's subject refused it (BUSBAR-3115).
#[test]
fn the_operator_is_an_admin_provider_not_an_operator_credential() {
    let operator = read("auth-oidc-plugin/examples/oidf_operator.rs");
    assert!(!operator.contains("Facts::OPERATOR"));
    assert!(operator.contains(r#"id.group("operator")?;"#));
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(
        r#""oidf-operator": { "module": "oidf-operator", "settings": {}, "max_admin_scope": "full" },"#
    ));
    assert!(driver.contains(r#""oidf-operator": { "operator": { "admin_scope": "full" } }"#));
}

/// p100834 ran the plan (26/46 PASSED). Every resource call was refused 403 insufficient_scope: the
/// token's roles were bound to `{}`, so the decisions listing reached no member. The subject now has
/// one decisions model (`oidf-resource`, a jev provider the listing never dials) and both token roles
/// are granted it (`allowed_decisions`, the plane's root term).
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
    // p100862: a provider in providers.yaml is not a config provider (BUSBAR-3128, "none configured").
    // p100874: a provider needs api_key; `none` is the secret reference for no key (never dialled).
    // p100883: the catalog entry (protocol, base_url) is providers.yaml's; config.yaml carries only the
    // deployment (its api_key) and must name a catalog entry (BUSBAR-3128).
    assert!(driver.contains(r#"protocol: jev\n  base_url: \"https://127.0.0.1:9\""#));
    assert!(driver.contains(r#""providers": { RESOURCE_MODEL: { "api_key": "none" } },"#));
}

/// p100834: client 2's pushed request was refused 400 'redirect_uri does not exactly match a
/// registered URI': the suite sends client 2's callback with `?dummy1=lorem&dummy2=ipsum`. Each
/// client registers both forms the suite uses.
#[test]
fn each_client_registers_the_callback_forms_the_suite_sends() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(
        r#""redirect_uris": [callback, format!("{callback}?dummy1=lorem&dummy2=ipsum")],"#
    ));
}

/// p100834: `ensure-signed-client-assertion-with-RS256-fails` was SKIPPED ("requires RSA keys ... the
/// alg in client configuration is 'ES256'"), and a SKIPPED module is not a pass. Client 1 signs with
/// an RSA key (PS256, the other FAPI 2.0 algorithm) so the module runs; client 2 keeps ES256, so
/// both client-authentication algorithms are exercised.
#[test]
fn client_one_signs_with_ps256_so_the_rs256_refusal_module_runs() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(r#""alg": "PS256""#));
    assert!(driver.contains(r#"ClientKey::Rsa(RsaKey::generate(&pki_dir, "client1", &log)?)"#));
    assert!(driver.contains(r#"ClientKey::Ec(EcKey::generate(&pki_dir, "client2", &log)?)"#));
}

/// L2 (9ca3d53a): the run's work dir held the private keys and the allow_untrusted plugins dir at a
/// predictable /tmp name, created with create_dir_all (accepting a dir someone made first) and never
/// removed. It is now a fresh dir under the job's project dir, created exclusively with mode 0700,
/// and removed at exit.
#[test]
fn the_work_dir_is_exclusive_private_and_removed() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(!driver.contains("temp_dir()"), "no shared /tmp work dir");
    assert!(driver.contains("DirBuilderExt"));
    assert!(driver.contains(".mode(0o700)"));
    assert!(driver.contains("fs::remove_dir_all(&work)"));
}

/// L2 (9ca3d53a): the engine that loads the unsigned operator, and every other child, inherited the
/// whole job environment. Every child is built by one constructor that clears the environment and
/// passes an explicit allowlist (no CI_* variable, no job token); the engine additionally gets only
/// the harness's first-party key.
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

/// p100947 ci: busbar-bad-patterns BP13 refuses reading the no-proxy variable outside its owner. Only
/// the instrument fetchers (curl to the registry and archives, git for the runner) get the proxy
/// variables (`fetcher()`); every loopback child (engine, suite, runner, the rig's own probes) gets
/// none, so loopback traffic never meets a proxy and no exclusion list is needed.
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

/// OWNER RULING (MAIN, 9 Dec): "if it matches spec it's a pass", for
/// `par-attempt-to-use-request_uri-for-different-client` ONLY. The rig turns that module's REVIEW
/// into PASS when the captured server response is exactly the refusal the spec allows: HTTP 400,
/// an error page naming `invalid_request_uri`, no redirect to the client (no Location header, the
/// browser stays on the authorization endpoint, the suite's callback is never reached), and nothing
/// else in the module but that one REVIEW condition. Checked mechanically, no hand-signed hash; every
/// other REVIEW stays a fail.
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
    for check in [
        "Some(400)",
        "<code>invalid_request_uri</code>",
        "\"location\"",
        "/callback",
        "ExpectInvalidRequestUriErrorPage",
        "text/html",
    ] {
        assert!(driver.contains(check), "spec_refusal checks {check}");
    }
    assert!(!driver.contains("signoff"), "no hand-signed page hash");
}

/// L2 nit (27bbe7e2): client 2's request is matched by its exact `client_id` query parameter, so a
/// future `oidf-client-20` cannot match.
#[test]
fn the_refusal_request_matches_client_two_exactly() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    assert!(driver.contains(".split(['?', '&'])"));
    assert!(driver.contains(".any(|param| param == client2)"));
}

/// A JVM option after `-jar <jar>` is an application argument: the suite server's TLS handshake
/// limit must precede `-jar` to reach the JVM.
#[test]
fn the_suite_servers_jvm_options_precede_the_jar() {
    let driver = read("auth-oidc-plugin/examples/oidf_conformance/main.rs");
    let option = driver
        .find(r#".arg("-Djdk.tls.maxHandshakeMessageSize=65536")"#)
        .expect("the handshake size option");
    let jar = driver.find(r#".arg("-jar")"#).expect("the -jar flag");
    assert!(option < jar, "the -D option precedes -jar");
}
