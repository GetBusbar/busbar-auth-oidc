// SPDX-License-Identifier: Apache-2.0

#[test]
fn conformance_requests_use_runtime_bearers() {
    let cases = include_str!("../../testing/conformance/cases.toml");
    let mut count = 0;
    for line in cases
        .lines()
        .filter(|line| line.trim_start().starts_with("headers ="))
    {
        for bearer in line.split("\"Bearer ").skip(1) {
            let (value, _) = bearer.split_once('"').expect("end of bearer header");
            if value == "not-a-jwt" {
                continue;
            }
            assert!(
                value.starts_with("{jwt:") && value.ends_with('}'),
                "a conformance bearer must refer to a runtime JWT specification"
            );
            count += 1;
        }
    }
    assert!(count > 0, "the OIDC suite must send signed requests");
}

#[test]
fn no_signed_token_or_key_is_committed_in_the_cases() {
    let cases = include_str!("../../testing/conformance/cases.toml");
    // Base64url prefix of `{"`, how every JOSE header starts.
    let jose = concat!("ey", "J");
    for (at, line) in cases.lines().enumerate() {
        assert!(
            !line.contains(jose),
            "cases.toml:{}: a committed signed token; state it as a [[jwt]] row",
            at + 1
        );
        assert!(
            !holds_a_key(line),
            "cases.toml:{}: a committed key set; serve the run's own",
            at + 1
        );
    }
}

// A basic TOML string escapes the JSON quotes and a literal one does not.
fn holds_a_key(line: &str) -> bool {
    line.replace('\\', "").contains(r#""kty""#)
}

#[test]
fn a_committed_key_is_seen_in_basic_and_literal_toml_strings() {
    for line in [
        r#"body = "{\"keys\":[{\"kty\":\"RSA\"}]}""#,
        r#"body = '{"keys":[{"kty":"RSA"}]}'"#,
        r#"body = '{"keys":[{"kid":"k1", "kty" : "EC"}]}'"#,
    ] {
        assert!(holds_a_key(line), "{line}");
    }
    assert!(!holds_a_key(r#"body = '{"keys":[]}'"#));
}
