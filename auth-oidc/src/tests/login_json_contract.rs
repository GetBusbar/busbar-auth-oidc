// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn selected_id_token_preserves_first_decoded_key_null_and_shape_rules() {
    for (body, expected) in [
        (r#"{"id_token":"first","id_token":"second"}"#, "first"),
        (r#"{"id_\u0074oken":"first","id_token":"second"}"#, "first"),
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
            r#"{"id_token":null,"id_token":"later"}"#,
            "the token endpoint's answer carries no id_token",
        ),
        (
            r#"{"id_token":7,"id_token":"later"}"#,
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
fn oauth_error_preserves_first_key_selection_and_allowlist() {
    assert_eq!(
        oauth_error(br#"{"error":"invalid_grant","error":"access_denied"}"#),
        Some("invalid_grant")
    );
    assert_eq!(
        oauth_error(br#"{"err\u006fr":"invalid_\u0067rant"}"#),
        Some("invalid_grant")
    );
    for body in [
        br#"{"error":null,"error":"invalid_grant"}"#.as_slice(),
        br#"{"error":1,"error":"invalid_grant"}"#,
        br#"{"error":"unknown","error":"invalid_grant"}"#,
        br#"["invalid_grant"]"#,
        b"null",
    ] {
        assert_eq!(oauth_error(body), None);
    }
}

#[test]
fn token_response_unknown_contents_keep_native_document_depth_acceptance() {
    // This legacy native parser is a test-only semantic oracle. The future borrowed selector
    // must match its boundary, including ignored fields, rather than unbounded raw skip.
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            for depth in [0, 1, 16, 252, 253, 254, 255, 256] {
                let nested = format!("{}null{}", "[".repeat(depth), "]".repeat(depth));
                let body =
                    format!(r#"{{"id_token":"ok","error":"invalid_grant","unused":{nested}}}"#);
                let native = sonic_rs::from_str::<sonic_rs::Value>(&body).is_ok();
                assert_eq!(
                    id_token_of(body.as_bytes()).is_ok(),
                    native,
                    "depth {depth}"
                );
                assert_eq!(
                    oauth_error(body.as_bytes()),
                    native.then_some("invalid_grant"),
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
    assert_eq!(token.as_slice(), b"first");

    let non_json_ws = b"\x0b{\"id_token\":\"ok\"}";
    let mut bad_read = SecureVec::zeroed(non_json_ws.len());
    assert!(Fields::read(non_json_ws, &mut bad_read).is_err());
    let mut bad_jwt = SecureVec::zeroed(non_json_ws.len());
    assert!(Fields::read_jwt(non_json_ws, &mut bad_jwt).is_err());
}
