// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// Pending exact root-selected SDK helper pin and consumer implementation. Intended as a child
// test module of login.rs, on Linux with jemalloc and both decay controls disabled. This file is
// not yet registered: it is source preparation, not executed or integrated custody proof.
use super::*;
use busbar_plugin_test::canary_scan::{WipeProof, CANARY_LEN, OFFSET, PAYLOAD_LEN};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn require_decay_off() {
    let settings =
        std::env::var("_RJEM_MALLOC_CONF").expect("Q24 requires jemalloc decay settings");
    assert!(settings
        .split(',')
        .any(|value| value == "dirty_decay_ms:-1"));
    assert!(settings
        .split(',')
        .any(|value| value == "muzzy_decay_ms:-1"));
}

fn document(proof: &WipeProof, prefix: &[u8], suffix: &[u8], escaped: bool) -> SecureVec {
    let mut text = SecureVec::zeroed(PAYLOAD_LEN);
    text.fill(b'P');
    proof.write_canary(&mut text[OFFSET..OFFSET + CANARY_LEN]);
    let encoded_len = text.len() * if escaped { 6 } else { 1 };
    let mut out = SecureVec::zeroed(prefix.len() + encoded_len + suffix.len());
    out[..prefix.len()].copy_from_slice(prefix);
    let target = &mut out[prefix.len()..prefix.len() + encoded_len];
    if escaped {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for (byte, slot) in text.iter().zip(target.chunks_exact_mut(6)) {
            slot.copy_from_slice(&[
                b'\\',
                b'u',
                b'0',
                b'0',
                HEX[(byte >> 4) as usize],
                HEX[(byte & 15) as usize],
            ]);
        }
    } else {
        target.copy_from_slice(&text);
    }
    out[prefix.len() + encoded_len..].copy_from_slice(suffix);
    out
}

#[test]
fn selected_id_token_leaves_no_parser_or_final_owner_copy() {
    require_decay_off();
    for escaped in [false, true] {
        let proof = WipeProof::new_text();
        {
            let input = document(&proof, br#"{"id_token":""#, br#""}"#, escaped);
            let selected = id_token_of(&input).expect("valid token response");
            assert_eq!(selected.len(), PAYLOAD_LEN);
            std::hint::black_box(selected.as_slice());
        }
        proof.assert_absent("OIDC actual id_token_of success and final owner drop");
    }
}

#[test]
fn late_malformed_token_response_leaves_no_credential_in_parser_or_retained_failure() {
    require_decay_off();
    let proof = WipeProof::new_text();
    let failure = {
        let input = document(
            &proof,
            br#"{"id_token":""#,
            br#"","unknown":"bad\q"}"#,
            true,
        );
        id_token_of(&input).expect_err("malformed later field must refuse")
    };
    assert_eq!(failure.code(), failed::F_PROTOCOL);
    proof.assert_absent("OIDC actual id_token_of late error with Fail still alive");
    std::hint::black_box(&failure);
}

#[test]
fn oauth_error_selection_drops_unselected_credentials() {
    require_decay_off();
    let proof = WipeProof::new_text();
    {
        let input = document(
            &proof,
            br#"{"error":"invalid_grant","access_token":""#,
            br#""}"#,
            true,
        );
        assert_eq!(oauth_error(&input), Some("invalid_grant"));
    }
    proof.assert_absent("OIDC actual oauth_error with unselected access token");
}

#[test]
fn nonce_binding_drops_all_decoded_claim_payloads() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    require_decay_off();
    let proof = WipeProof::new_text();
    {
        let payload = document(
            &proof,
            br#"{"nonce":"nonce-1","private_claim":""#,
            br#""}"#,
            true,
        );
        let encoded_len = base64::encoded_len(payload.len(), false).expect("bounded fixture");
        let mut token = SecureVec::zeroed(4 + encoded_len + 5);
        token[..4].copy_from_slice(b"e30.");
        let encoded = URL_SAFE_NO_PAD
            .encode_slice(&payload, &mut token[4..4 + encoded_len])
            .expect("sized output");
        assert_eq!(encoded, encoded_len);
        token[4 + encoded_len..].copy_from_slice(b".c2ln");
        assert!(nonce_binds(std::str::from_utf8(&token).unwrap(), "nonce-1"));
    }
    proof.assert_absent("OIDC actual nonce_binds and decoded private claim");
}
