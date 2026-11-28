// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Wipe proofs on the actual credential entry points: every heap block freed while a credential is parsed, selected,
//! verified or dropped is scanned for the canary it carries (`busbar_plugin_sdk::ffi::test_watch`, the sdk's allocation
//! watch). A freed block that still holds the canary was not wiped. The watch is this test binary's global allocator.
use std::sync::{Mutex, MutexGuard, PoisonError};

use busbar_plugin_sdk::ffi::test_watch::{Freed, Watch};

use super::*;

#[global_allocator]
pub(crate) static WATCH: Watch = Watch::new();

/// Letters, digits and `-` only: it survives form and URL encoding verbatim.
pub(crate) const CANARY: &[u8] = b"OIDC-WIPE-CANARY-0123456789abcdef";
pub(crate) const PAYLOAD_LEN: usize = 256;
pub(crate) const OFFSET: usize = 64;

/// One watch is armed at a time: a concurrent test's frees would be counted into this one.
pub(crate) fn scan() -> MutexGuard<'static, ()> {
    static SCAN: Mutex<()> = Mutex::new(());
    SCAN.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn clean(freed: &Freed, what: &str) {
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "{what}: a freed block still held the credential"
    );
}

/// `prefix` + a payload carrying the canary (each byte `\u00XX`-escaped when `escaped`, so the decoder runs while the
/// canary stays visible on the wire) + `suffix`.
fn document(prefix: &[u8], suffix: &[u8], escaped: bool) -> SecureVec {
    let mut text = SecureVec::zeroed(PAYLOAD_LEN);
    text.fill(b'P');
    text[OFFSET..OFFSET + CANARY.len()].copy_from_slice(CANARY);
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
    for escaped in [false, true] {
        let _scan = scan();
        let freed = WATCH.armed(CANARY, || {
            let input = document(br#"{"id_token":""#, br#""}"#, escaped);
            let selected = id_token_of(&input).expect("valid token response");
            drop(input);
            assert_eq!(selected.len(), PAYLOAD_LEN);
            std::hint::black_box(selected.as_slice());
        });
        clean(&freed, "id_token_of success and final owner drop");
    }
}

#[test]
fn late_malformed_token_response_leaves_no_credential_in_parser_or_retained_failure() {
    let _scan = scan();
    let mut kept = None;
    let freed = WATCH.armed(CANARY, || {
        let input = document(br#"{"id_token":""#, br#"","unknown":"bad\q"}"#, true);
        kept = Some(id_token_of(&input).expect_err("malformed later field must refuse"));
    });
    let failure = kept.unwrap();
    assert_eq!(failure.code(), failed::F_PROTOCOL);
    clean(&freed, "id_token_of late error with Fail still alive");
    std::hint::black_box(&failure);
}

#[test]
fn oauth_error_selection_drops_unselected_credentials() {
    let _scan = scan();
    let freed = WATCH.armed(CANARY, || {
        let input = document(
            br#"{"error":"invalid_grant","access_token":""#,
            br#""}"#,
            true,
        );
        assert_eq!(oauth_error(&input), Some("invalid_grant"));
    });
    clean(&freed, "oauth_error with an unselected access token");
}

#[test]
fn nonce_binding_drops_all_decoded_claim_payloads() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    for escaped in [false, true] {
        let _scan = scan();
        let freed = WATCH.armed(CANARY, || {
            let payload = document(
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
        });
        clean(&freed, "nonce_binds and the decoded private claim");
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
    for escaped in [false, true] {
        for (prefix, suffix) in [
            (br#"{"alg":"RS256","kid":""#.as_slice(), br#""}"#.as_slice()),
            (br#"{"alg":"RS256","crit":[""#, br#""]}"#),
            (br#"{"alg":"RS256","private":""#, br#""}"#),
        ] {
            let _scan = scan();
            let freed = WATCH.armed(CANARY, || {
                let header = document(prefix, suffix, escaped);
                let token = compact(&header, b"{}");
                let parts = jwt::split_signed(std::str::from_utf8(&token).unwrap()).unwrap();
                std::hint::black_box(&parts);
            });
            clean(&freed, "split_signed header owners dropped");
        }
    }
}

struct Signature(bool);
impl crate::io::Crypto for Signature {
    fn check_signature(
        &self,
        _: busbar_plugin_sdk::host::Sig,
        _: busbar_plugin_sdk::host::Key<'_>,
        _: &[u8],
        signature: &[u8],
    ) -> Result<bool, busbar_plugin_sdk::host::CryptoErr> {
        Ok(self.0 && signature == b"sig")
    }
}

#[test]
fn actual_verification_drops_private_claims_on_success_and_refusal() {
    for escaped in [false, true] {
        for signature_ok in [true, false] {
            let _scan = scan();
            let mut kept = None;
            let freed = WATCH.armed(CANARY, || {
                let payload = document(
                    br#"{"iss":"https://idp.example","aud":"api","sub":"user","exp":1900000000,"private":""#,
                    br#""}"#,
                    escaped,
                );
                let token = compact(br#"{"alg":"RS256","kid":"k1"}"#, &payload);
                let keys = crate::jwks::JwkSet::parse(crate::tests::JWKS.as_bytes())
                    .unwrap()
                    .set;
                let verifier = crate::claims::Verifier::new("https://idp.example", "api", "groups");
                kept = Some(
                    crate::verify::judge(
                        &Signature(signature_ok),
                        Some(&keys),
                        &verifier,
                        std::str::from_utf8(&token).unwrap(),
                        1_800_000_000,
                    )
                    .unwrap(),
                );
            });
            let verdict = kept.unwrap();
            if signature_ok {
                assert!(matches!(verdict, crate::verify::Verdict::Identity(_)));
            } else {
                assert!(matches!(verdict, crate::verify::Verdict::Rejected { .. }));
            }
            clean(&freed, "judge with the final verdict retained");
            std::hint::black_box(&verdict);
        }
    }
}

#[test]
fn selected_token_is_wiped_when_its_consumer_unwinds() {
    struct ConsumerUnwind;

    let _scan = scan();
    let mut panic = None;
    let freed = WATCH.armed(CANARY, || {
        panic = Some(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let input = document(br#"{"id_token":""#, br#""}"#, true);
                let token = id_token_of(&input).expect("valid token response");
                assert_eq!(token.len(), PAYLOAD_LEN);
                std::hint::black_box(token.as_slice());
                std::panic::panic_any(ConsumerUnwind);
            }))
            .expect_err("the consumer unwinds"),
        );
    });
    assert!(panic.unwrap().is::<ConsumerUnwind>());
    clean(&freed, "id_token_of output dropped during unwind");
}

/// The control: an ordinary, unwiped copy of a credential is seen by the same watch, so the proofs above are not blind.
#[test]
fn an_ordinary_copy_of_a_credential_is_detected_by_the_same_watch() {
    let _scan = scan();
    let freed = WATCH.armed(CANARY, || {
        let input = document(br#"{"id_token":""#, br#""}"#, false);
        let copy = input.as_slice().to_vec();
        drop(std::hint::black_box(copy));
    });
    assert!(freed.blocks_containing_canary > 0);
}
