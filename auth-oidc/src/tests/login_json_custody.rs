// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

// Actual credential entrypoints. Linux jemalloc controls must be enabled by the CI runner.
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
        for (byte, slot) in text.iter().zip(target.as_chunks_mut::<6>().0) {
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
        let mut proof = WipeProof::new_text();
        {
            let input = document(&proof, br#"{"id_token":""#, br#""}"#, escaped);
            let selected = id_token_of(&input).expect("valid token response");
            drop(input);
            assert_eq!(selected.len(), PAYLOAD_LEN);
            std::hint::black_box(selected.as_slice());
            proof.assert_held("OIDC actual id_token_of selected owner remains live");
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
    for escaped in [false, true] {
        let proof = WipeProof::new_text();
        {
            let payload = document(
                &proof,
                br#"{"nonce":"nonce-1","private_claim":""#,
                br#""}"#,
                escaped,
            );
            let encoded_len = base64::encoded_len(payload.len(), false).expect("bounded fixture");
            let mut token = SecureVec::zeroed(4 + encoded_len + 5);
            token[..4].copy_from_slice(b"e30.");
            let encoded = URL_SAFE_NO_PAD
                .encode_slice(&payload, &mut token[4..4 + encoded_len])
                .expect("sized output");
            assert_eq!(encoded, encoded_len);
            token[4 + encoded_len..].copy_from_slice(b".c2ln");
            assert_eq!(
                nonce_binds(std::str::from_utf8(&token).unwrap(), "nonce-1"),
                Some(true)
            );
        }
        proof.assert_absent("OIDC actual nonce_binds and decoded private claim");
    }
}

fn compact(header: &[u8], payload: &[u8]) -> SecureVec {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let h = base64::encoded_len(header.len(), false).expect("bounded header");
    let p = base64::encoded_len(payload.len(), false).expect("bounded payload");
    let mut token = SecureVec::zeroed(h + 1 + p + 5);
    assert_eq!(
        URL_SAFE_NO_PAD
            .encode_slice(header, &mut token[..h])
            .unwrap(),
        h
    );
    token[h] = b'.';
    assert_eq!(
        URL_SAFE_NO_PAD
            .encode_slice(payload, &mut token[h + 1..h + 1 + p])
            .unwrap(),
        p
    );
    token[h + 1 + p..].copy_from_slice(b".c2ln");
    token
}

#[test]
fn signed_parts_drop_selected_and_unselected_header_strings() {
    require_decay_off();
    for escaped in [false, true] {
        for (prefix, suffix) in [
            (br#"{"alg":"RS256","kid":""#.as_slice(), br#""}"#.as_slice()),
            (br#"{"alg":"RS256","crit":[""#, br#""]}"#),
            (br#"{"alg":"RS256","private":""#, br#""}"#),
        ] {
            let proof = WipeProof::new_text();
            {
                let header = document(&proof, prefix, suffix, escaped);
                let token = compact(&header, b"{}");
                let parts = jwt::split_signed(std::str::from_utf8(&token).unwrap()).unwrap();
                std::hint::black_box(&parts);
            }
            proof.assert_absent("OIDC actual split_signed header owners dropped");
        }
    }
}

struct Signature(bool);
impl crate::io::Crypto for Signature {
    fn check_signature(
        &self,
        _: busbar_plugin_abi::host::Sig,
        _: busbar_plugin_abi::host::Key<'_>,
        _: &[u8],
        signature: &[u8],
    ) -> Result<bool, busbar_plugin_abi::host::CryptoErr> {
        Ok(self.0 && signature == b"sig")
    }
}

#[test]
fn actual_verification_drops_private_claims_on_success_and_refusal() {
    require_decay_off();
    for escaped in [false, true] {
        for signature_ok in [true, false] {
            let proof = WipeProof::new_text();
            let verdict = {
                let payload = document(
                &proof,
                br#"{"iss":"https://idp.example","aud":"api","sub":"user","exp":1900000000,"private":""#,
                br#""}"#,
                escaped,
            );
                let token = compact(br#"{"alg":"RS256","kid":"k1"}"#, &payload);
                let keys = crate::jwks::JwkSet::parse(crate::tests::JWKS.as_bytes())
                    .unwrap()
                    .set;
                let verifier = crate::claims::Verifier::new("https://idp.example", "api", "groups");
                crate::verify::judge(
                    &Signature(signature_ok),
                    Some(&keys),
                    &verifier,
                    std::str::from_utf8(&token).unwrap(),
                    1_800_000_000,
                )
                .unwrap()
            };
            if signature_ok {
                assert!(matches!(verdict, crate::verify::Verdict::Identity(_)));
            } else {
                assert!(matches!(verdict, crate::verify::Verdict::Rejected { .. }));
            }
            proof.assert_absent("OIDC actual judge with final verdict retained");
            std::hint::black_box(&verdict);
        }
    }
}

#[test]
fn selected_token_is_wiped_when_its_consumer_unwinds() {
    struct ConsumerUnwind;

    require_decay_off();
    let proof = WipeProof::new_text();
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let input = document(&proof, br#"{"id_token":""#, br#""}"#, true);
        let token = id_token_of(&input).expect("valid token response");
        assert_eq!(token.len(), PAYLOAD_LEN);
        std::hint::black_box(token.as_slice());
        std::panic::panic_any(ConsumerUnwind);
    }))
    .expect_err("the consumer unwinds");
    assert!(panic.is::<ConsumerUnwind>());
    proof.assert_absent("OIDC actual id_token_of output dropped during unwind");
}
