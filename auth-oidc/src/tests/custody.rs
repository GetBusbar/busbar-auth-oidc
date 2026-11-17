// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_abi::secure::SecureVec;

use super::*;

#[test]
fn fetched_fields_and_decoded_tokens_keep_the_shared_guard() {
    fn guarded(bytes: SecureVec) -> SecureVec {
        bytes
    }
    let host = Host::new();
    host.answer(
        200,
        &[("authorization", "response-credential")],
        "token-body",
    );
    let answer = host.answers.lock().unwrap().pop_front().unwrap().unwrap();
    let body = guarded(answer.body);
    let header = guarded(answer.headers.into_iter().next().unwrap().1);
    assert_eq!(body.as_slice(), b"token-body");
    assert_eq!(header.as_slice(), b"response-credential");
    let token = guarded(crate::jwt::decode_wiped("c2VjcmV0").unwrap());
    assert_eq!(token.as_slice(), b"secret");
    assert!(crate::jwt::decode_wiped("c2VjcmV0!").is_err());
}

#[test]
fn secret_and_callback_decoding_keep_the_shared_guard() {
    let mut host = Host::new();
    host.secret = Some(b"client-secret".to_vec());
    let secret: SecureVec = block_on(host.secret(SecretHandle(1))).unwrap();
    assert_eq!(secret.as_slice(), b"client-secret");
    let code: SecureVec = crate::form::query_value("code=a%2Bb+c%26d", "code").unwrap();
    assert_eq!(code.as_slice(), b"a+b c&d");
    assert!(crate::form::query_value("code=%FF", "code").is_none());
    let malformed: SecureVec = crate::form::query_value("code=%+%ZZ", "code").unwrap();
    assert_eq!(malformed.as_slice(), b"% %ZZ");
}

#[test]
fn credential_form_growth_preserves_every_encoded_byte() {
    let secret = "a &+é".repeat(2048);
    let form = crate::form::Form::new()
        .pair("client_secret", &secret)
        .pair("code_verifier", "verifier");
    let expected = format!(
        "client_secret={}&code_verifier=verifier",
        "a%20%26%2B%C3%A9".repeat(2048)
    );
    assert_eq!(form.bytes(), expected.as_bytes());
}
