// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! End-to-end coverage of the `busbar-auth-oidc-plugin` cdylib DROPPED IN through the real loader's

/// Use the same explicit fresh image and deterministic fallback as conformance tests.
fn plugin_path() -> std::path::PathBuf {
    support::cdylib_path()
        .expect("build the actual busbar_auth_oidc_plugin cdylib before this test")
}

#[path = "support/e2e.rs"]
mod support;
use support::{Arm, Idp, Issuer};

/// End-to-end SUCCESS: dlopen the real auth-oidc-plugin cdylib, `open` it against a config naming
#[test]
fn load_and_exercise_auth_oidc_plugin_success() {
    let _one = support::serial();
    let path = plugin_path();

    let key = Issuer::start("test-kid-1");
    const AUDIENCE: &str = "api://busbar-client";
    let cfg = serde_json::json!({
        "issuer": support::ISSUER,
        "audience": AUDIENCE,
        "jwks_url": support::JWKS_URL,
    })
    .to_string();

    let idp = Idp::secure_carrier(&key);
    let module = support::bind(&Arm::File(&path), &idp);
    assert_eq!(module.plugin.name(), "busbar-auth-oidc");
    support::open(&module.plugin, &cfg, None).expect("the module opens across the door");

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = serde_json::json!({
        "iss": support::ISSUER,
        "aud": AUDIENCE,
        "exp": now + 3600,
        "nbf": now - 10,
        "sub": "subject-guid",
        "preferred_username": "alice@contoso.example",
        "name": "Alice Example",
        "groups": ["11111111-aaaa", "22222222-bbbb"],
    });
    let token = key.sign(&claims);

    let identified = module.verify(Some(&token), None);
    assert!(
        identified.starts_with(
            "verdict 1 subject=Some(\"oidc-v2:aHR0cHM6Ly9pZHAuY29uZm9ybWFuY2UuZXhhbXBsZS92Mi4w:subject-guid\") name=Some(\"Alice Example\") \
             groups=[\"11111111-aaaa\", \"22222222-bbbb\"]"
        ),
        "expected the JWKS fetch through the host + real signature verification to identify the \
         caller, got {identified}"
    );
    let sent = idp.sent();
    assert_eq!(sent.len(), 1, "one JWKS GET, no discovery: {sent:?}");
    assert_eq!(
        support::strays(&sent, 2 * 3, &support::declared_targets(3)),
        Vec::<String>::new()
    );

    assert_eq!(
        (sent[0].need, sent[0].target.as_str(), sent[0].path.as_str()),
        (1 + 3, support::JWKS_URL, "/keys")
    );

    let forged_token = Issuer::start("test-kid-1").sign(&claims);
    assert_eq!(
        module.verify(Some(&forged_token), None),
        "verdict 2 ",
        "a token signed by the wrong key must be rejected across the door"
    );
}

#[path = "support/subject.rs"]
mod subject;
use subject::build_real_binaries;

/// The test's scratch directory, removed when it drops.
struct Scratch(std::path::PathBuf);

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Core's own admission of this plugin, store-free: core's published `busbar` (`BUSBAR_BIN`) is pointed
/// at a plugins directory holding only this plugin's real `busbar-plugin-pack` archive (unsigned,
/// admitted by the audited `plugins.trust.allow_unsigned: true`) and a minimal configuration, and
/// `busbar --list-plugins` must list it: ready, `kind: auth`, with the name and alias this plugin states.
///
/// `--validate` and a full boot also require a store plugin (core's published binary links none), and a
/// plugin relies only on core, so they are not used here. The full-boot install-through-the-admin-API
/// flow belongs to the QA integration suite (GetBusbar/busbar #217).
#[test]
fn oidc_plugin_is_admitted_by_core() {
    let so_path = plugin_path();
    let (busbar_bin, pack_bin) = build_real_binaries();
    let work = Scratch(std::env::temp_dir().join(format!(
        "busbar-oidc-admit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&work.0).expect("exclusively create the fixture directory");
    let plugins_dir = work.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    let status = std::process::Command::new(&pack_bin)
        .args([
            "pack",
            "--lib",
            so_path.to_str().unwrap(),
            "--name",
            "busbar-auth-oidc",
            "--alias",
            "oidc",
            "--kind",
            "auth",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "oidc plugin-side admission test",
            "--license",
            "Apache-2.0",
            "--out",
            plugins_dir
                .join("busbar-auth-oidc.tar.gz")
                .to_str()
                .unwrap(),
            "--allow-unsigned",
        ])
        .env_remove("BUSBAR_SIGN_KEY")
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
    // core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_unsigned: true\n",
            plugins_dir.display()
        ),
    )
    .unwrap();

    let output = std::process::Command::new(&busbar_bin)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    let row = said
        .lines()
        .find(|line| line.contains("busbar-auth-oidc.tar.gz"))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"));
    let columns: Vec<&str> = row.split_whitespace().collect();
    assert!(
        columns.contains(&"busbar-auth-oidc")
            && columns.contains(&"oidc")
            && columns.contains(&"auth"),
        "core reads the plugin's name, alias and kind: {row}"
    );
    assert!(
        columns.contains(&"ready"),
        "core admits the plugin (status ready): {row}"
    );
}

/// End-to-end FAILURE: a plugin `open` refusal (malformed config) must surface back across the door
#[test]
fn load_and_exercise_auth_oidc_plugin_bad_config_fails_over_abi() {
    let _one = support::serial();
    let path = plugin_path();
    let key = Issuer::start("k");
    let dropped = || support::bind(&Arm::File(&path), &Idp::secure_carrier(&key));

    let err = support::open(&dropped().plugin, "", None)
        .expect_err("empty config must fail to open, not silently succeed");
    assert!(
        err.contains("settings: none provided"),
        "the plugin's own error message should survive the door intact: {err}"
    );

    let err = support::open(
        &dropped().plugin,
        r#"{"issuer": "https://idp.example/v2.0"}"#,
        None,
    )
    .expect_err("config missing a required field must fail to open");
    assert!(
        err.contains("settings: missing field `audience`"),
        "got: {err}"
    );
}
