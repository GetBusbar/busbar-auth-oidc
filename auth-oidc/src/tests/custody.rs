// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::secure::SecureVec;

use super::*;
use crate::login::json_custody::{clean, scan, CANARY, OFFSET, PAYLOAD_LEN, WATCH};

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
    assert!(crate::jwt::decode_wiped("c2VjcmV0!").is_none());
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

#[test]
fn cancelling_a_pending_exchange_releases_the_borrowed_form() {
    use std::sync::atomic::{AtomicBool, Ordering};

    const SECRET_SUFFIX: &[u8] = b"secret & value";

    struct PendingHost {
        inner: Host,
        secret: Mutex<Option<SecureVec>>,
        entered: AtomicBool,
        cancelled: AtomicBool,
    }
    struct Cancelled<'a>(&'a AtomicBool);
    impl Drop for Cancelled<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    impl Crypto for PendingHost {
        fn check_signature(
            &self,
            alg: Sig,
            key: Key<'_>,
            message: &[u8],
            signature: &[u8],
        ) -> Result<bool, CryptoErr> {
            self.inner.check_signature(alg, key, message, signature)
        }
    }
    impl Io for PendingHost {
        fn now_s(&self) -> u64 {
            NOW
        }
        fn random_into(&self, buf: &mut [u8]) -> Result<(), CryptoErr> {
            self.inner.random_into(buf)
        }
        fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec, CryptoErr> {
            self.inner.digest(hash, data)
        }
        async fn secret(&self, _: SecretHandle) -> Result<SecureVec, NeedErr> {
            self.secret.lock().unwrap().take().ok_or(NeedErr::Absent)
        }
        async fn call(&self, call: &Call<'_>) -> Result<Answer, NeedErr> {
            let _cancelled = Cancelled(&self.cancelled);
            let mut fields = call.body.rsplit(|&byte| byte == b'&');
            let payload = fields
                .next()
                .and_then(|field| field.strip_prefix(b"client_secret="))
                .and_then(|secret| secret.strip_suffix(b"secret%20%26%20value"))
                .expect("the form ends with the encoded client secret");
            assert!(fields
                .filter_map(|field| field.strip_prefix(b"code_verifier="))
                .any(|value| value == RFC_VERIFIER.as_bytes()));
            assert_eq!(payload.len(), PAYLOAD_LEN);
            assert!(&payload[OFFSET..OFFSET + CANARY.len()] == CANARY);
            self.entered.store(true, Ordering::SeqCst);
            std::future::poll_fn(|_| {
                std::hint::black_box(call.body);
                Poll::<Result<Answer, NeedErr>>::Pending
            })
            .await
        }
        fn log(&self, level: u32, error: u16, msg: &str) {
            self.inner.log(level, error, msg);
        }
    }
    let _scan = scan();
    let freed = WATCH.armed(CANARY, || {
        let mut secret = SecureVec::zeroed(PAYLOAD_LEN + SECRET_SUFFIX.len());
        secret[..PAYLOAD_LEN].fill(b'.');
        secret[OFFSET..OFFSET + CANARY.len()].copy_from_slice(CANARY);
        secret[PAYLOAD_LEN..].copy_from_slice(SECRET_SUFFIX);
        let host = PendingHost {
            inner: Host::new(),
            secret: Mutex::new(Some(secret)),
            entered: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        };
        let p = provider(&format!(r#", "client_secret":{{"$secret":5}}{WIRED}"#));
        let bytes = complete_input(b"code=abc", b"nonce-1", ISSUER);
        let step = login::Step::parse(auth::LOGIN_COMPLETE, &bytes).unwrap();
        let mut future = Box::pin(login::login(&host, &p, step));
        let mut context = Context::from_waker(Waker::noop());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(future.as_mut().poll(&mut context).is_pending());
        assert!(host.entered.load(Ordering::SeqCst));
        assert!(!host.cancelled.load(Ordering::SeqCst));
        // The host moved the source secret into login and dropped the comparison buffer before yielding.
        drop(future);
        assert!(host.cancelled.load(Ordering::SeqCst));
        assert!(host.inner.logs().is_empty());
    });
    clean(
        &freed,
        "cancelling the token exchange wipes the credential form",
    );
}

#[test]
fn invalid_secret_utf8_refuses_before_sending_a_form() {
    let mut host = Host::new();
    host.secret = Some(vec![0xff, b's', b'e', b'c', b'r', b'e', b't']);
    let p = provider(&format!(r#", "client_secret":{{"$secret":5}}{WIRED}"#));
    let bytes = complete_input(b"code=abc", b"nonce-1", ISSUER);
    let failure = run_login(&host, &p, auth::LOGIN_COMPLETE, &bytes).unwrap_fail();
    assert_eq!(failure.status(), Status::FAILED);
    assert_eq!(failure.code(), failed::F_INTERNAL);
    assert_eq!(failure.text(), "the client secret is not UTF-8");
    assert!(host.sent().is_empty());
}
