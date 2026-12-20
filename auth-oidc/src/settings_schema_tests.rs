// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The embedded schema (what core validates the bound settings against before `check` and `open`) and the plugin's
//! own settings reader agree on representative settings: each document is accepted by both or refused by both.
//! The reader also checks URL validity and the issuer UTF-8 byte limit.

use serde_json::{json, Value};

use crate::config::Config;
use crate::SETTINGS_SCHEMA;

fn agree(cases: &[(Value, bool)]) {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    assert_eq!(schema["x-busbar-principal-format"], "oidc-v2");
    assert_eq!(
        schema["x-busbar-principal-domain-fields"],
        json!([
            {"pointer": "/issuer", "required": true},
            {"pointer": "/audience", "required": true},
            {"pointer": "/client_id", "required": false},
            {"pointer": "/subject_claim", "required": false},
        ])
    );
    let validator = jsonschema::validator_for(&schema).expect("a valid settings schema");
    for (settings, accepted) in cases {
        assert_eq!(
            validator.is_valid(settings),
            *accepted,
            "schema: {settings}"
        );
        let read = sonic_rs::from_str::<sonic_rs::Value>(&settings.to_string())
            .map_err(|_| ())
            .and_then(|value| Config::read(&value).map(|_| ()).map_err(|_| ()));
        assert_eq!(read.is_ok(), *accepted, "reader: {settings}");
    }
}

#[test]
fn the_subject_claim_description_explains_the_browser_login_requirement() {
    let schema: Value = serde_json::from_str(SETTINGS_SCHEMA).expect("schema JSON");
    let description = schema["properties"]["subject_claim"]["description"]
        .as_str()
        .expect("subject_claim description");
    assert!(description.contains("Browser login"));
    assert!(description.contains("requires a nonblank ASCII 'sub'"));
    assert!(description.contains("even when 'oid' is pinned"));
}

#[test]
fn the_schema_matches_the_settings_reader() {
    let minimal = json!({"issuer": "https://issuer.example", "audience": "api"});
    agree(&[
        (minimal.clone(), true),
        (json!({}), false),
        (json!([]), false),
    ]);
    for (key, value, accepted) in [
        ("audience", json!("\u{2003}"), false),
        ("issuer", json!("https://issuer.example "), false),
        ("issuer", json!("\u{00A0}https://issuer.example"), false),
        ("role_claim", json!(""), false),
        ("role_claim", Value::Null, true),
        ("role_claim", json!("roles"), true),
        ("subject_claim", json!("sub"), true),
        ("subject_claim", json!("oid"), true),
        ("subject_claim", Value::Null, true),
        ("subject_claim", json!("email"), false),
        ("subject_claim", json!(""), false),
        ("subject_claim", json!(1), false),
        ("client_id", Value::Null, true),
        ("client_id", json!(" "), false),
        ("jwks_url", Value::Null, true),
        ("jwks_url", json!("https://issuer.example/keys"), true),
        ("jwks_url", json!(" "), false),
        ("jwks_ttl_secs", json!(3600), true),
        ("jwks_ttl_secs", Value::Null, true),
        ("jwks_ttl_secs", json!(-1), false),
        ("jwks_ttl_secs", json!("soon"), false),
        ("jwks_min_refetch_secs", json!(60), true),
        ("jwks_min_refetch_secs", Value::Null, true),
        ("jwks_min_refetch_secs", json!("invalid"), false),
        (
            "authorization_endpoint",
            json!("https://id.example/a "),
            false,
        ),
        ("ca_cert_pem", json!({"$trust": 1}), true),
        ("ca_cert_pem", json!({"$trust": 65535}), true),
        ("ca_cert_pem", json!({"$trust": 65536}), false),
        ("ca_cert_pem", json!({"$trust": 0}), false),
        ("ca_cert_pem", json!("-----BEGIN CERTIFICATE-----"), false),
        ("client_secret", json!({"$secret": 2}), true),
        ("client_secret", json!({"$secret": 65536}), false),
        ("client_secret", json!({"$secret": 2, "extra": 1}), false),
        ("client_secret", json!("hunter2"), false),
        ("scopes", json!(["profile"]), true),
        (
            "scopes",
            json!(["!", "#", "[", "]", "~", "api://read"]),
            true,
        ),
        ("scopes", json!([""]), false),
        ("scopes", json!(["profile", " "]), false),
        ("scopes", json!(["profile email"]), false),
        ("scopes", json!(["profile\n"]), false),
        ("scopes", json!(["profile\""]), false),
        ("scopes", json!(["profile\\"]), false),
        ("scopes", json!(["pröfile"]), false),
        ("scopes", json!("profile"), false),
        ("surprise", json!(1), false),
    ] {
        let mut settings = minimal.clone();
        settings[key] = value;
        agree(&[(settings, accepted)]);
    }
}
