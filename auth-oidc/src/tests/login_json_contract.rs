// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn selected_id_token_is_the_last_decoded_key_and_keeps_null_and_shape_rules() {
    for (body, expected) in [
        (r#"{"id_token":"first","id_token":"second"}"#, "second"),
        (r#"{"id_token":"first","id_\u0074oken":"second"}"#, "second"),
        (r#"{"id_token":null,"id_token":"later"}"#, "later"),
        (r#"{"id_token":7,"id_token":"later"}"#, "later"),
        (r#"{"id_token":"a\u0062\n\ud83d\ude04"}"#, "ab\n😄"),
        (r#"{"id_token":""}"#, ""),
        (
            r#"{"id_token":"ok","unused":123456789012345678901234567890}"#,
            "ok",
        ),
    ] {
        let token = id_token_of(body.as_bytes()).expect("accepted token shape");
        assert_eq!(token.as_slice(), expected.as_bytes());
    }
    for (body, reason) in [
        ("null", "the token endpoint's answer is not a JSON object"),
        ("[]", "the token endpoint's answer is not a JSON object"),
        ("{}", "the token endpoint's answer carries no id_token"),
        (
            r#"{"id_token":"earlier","id_token":null}"#,
            "the token endpoint's answer carries no id_token",
        ),
        (
            r#"{"id_token":"earlier","id_token":7}"#,
            "the token endpoint's id_token is not a string",
        ),
        (
            r#"{"id_token":false}"#,
            "the token endpoint's id_token is not a string",
        ),
        (
            r#"{"id_token":{}}"#,
            "the token endpoint's id_token is not a string",
        ),
    ] {
        let failure = id_token_of(body.as_bytes()).expect_err("refused token shape");
        assert_eq!(failure.code(), failed::F_PROTOCOL);
        assert_eq!(failure.text(), reason);
    }
}

#[test]
fn selected_fields_still_validate_the_whole_document_before_semantic_refusal() {
    for body in [
        br#"{"id_token":"ok","unknown":"bad\q"}"#.as_slice(),
        br#"{"id_token":null,"unknown":"\ud800"}"#,
        br#"{"id_token":7,"unknown":[1,]}"#,
        br#"{"id_token":"ok"} trailing"#,
        b"{\"id_token\":\"ok\",\"unknown\":\"\xff\"}",
    ] {
        let failure = id_token_of(body).expect_err("invalid full document");
        assert_eq!(failure.code(), failed::F_PROTOCOL);
        assert_eq!(
            failure.text(),
            "the token endpoint's answer is not a JSON document"
        );
    }
    assert_eq!(
        oauth_error(br#"{"error":"invalid_grant","unknown":"bad\q"}"#),
        None
    );
}

#[test]
fn oauth_error_is_the_last_decoded_key_and_keeps_its_allowlist() {
    assert_eq!(
        oauth_error(br#"{"error":"access_denied","error":"invalid_grant"}"#),
        Some("invalid_grant")
    );
    assert_eq!(
        oauth_error(br#"{"err\u006fr":"invalid_\u0067rant"}"#),
        Some("invalid_grant")
    );
    for body in [
        br#"{"error":"invalid_grant","error":null}"#.as_slice(),
        br#"{"error":"invalid_grant","error":1}"#,
        br#"{"error":"invalid_grant","error":"server_error"}"#,
        br#"["invalid_grant"]"#,
        b"null",
    ] {
        assert_eq!(oauth_error(body), None);
    }
}

#[test]
fn token_response_unknown_contents_keep_native_document_depth_acceptance() {
    std::thread::Builder::new()
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            for depth in [0, 1, 16, 126, 127, 128, 129, 256] {
                let nested = format!("{}null{}", "[".repeat(depth), "]".repeat(depth));
                let body =
                    format!(r#"{{"id_token":"ok","error":"invalid_grant","unused":{nested}}}"#);
                let within_limit = depth < busbar_plugin_sdk::json::MAX_JSON_DEPTH;
                assert_eq!(
                    id_token_of(body.as_bytes()).is_ok(),
                    within_limit,
                    "depth {depth}"
                );
                assert_eq!(
                    oauth_error(body.as_bytes()),
                    within_limit.then_some("invalid_grant"),
                    "depth {depth}"
                );
            }
        })
        .expect("isolated native depth corpus")
        .join()
        .expect("native depth corpus must not overflow");
}

#[test]
fn leading_json_whitespace_before_object_is_accepted_by_fields_readers() {
    let input = b" \t\n\r{\"id_token\":\"first\",\"id_token\":\"second\"}";
    let mut read_buf = SecureVec::zeroed(input.len());
    let fields = Fields::read(input, &mut read_buf).expect("leading JSON whitespace");
    assert!(fields.is_object());
    assert_eq!(fields.string("id_token").as_deref(), Some("first"));

    let mut jwt_buf = SecureVec::zeroed(input.len());
    let jwt_fields = Fields::read_jwt(input, &mut jwt_buf).expect("leading JSON whitespace");
    assert!(jwt_fields.is_object());
    assert_eq!(jwt_fields.string("id_token").as_deref(), Some("second"));

    let token = id_token_of(input).expect("token response with leading whitespace");
    assert_eq!(token.as_slice(), b"second");

    let non_json_ws = b"\x0b{\"id_token\":\"ok\"}";
    let mut bad_read = SecureVec::zeroed(non_json_ws.len());
    assert!(Fields::read(non_json_ws, &mut bad_read).is_err());
    let mut bad_jwt = SecureVec::zeroed(non_json_ws.len());
    assert!(Fields::read_jwt(non_json_ws, &mut bad_jwt).is_err());
}
