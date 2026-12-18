// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Guards for the per-request path: the work a verify does that does not depend on the token.

use super::*;
use crate::keys::KeyEpoch;

const READS: usize = 1000;

/// A steady-state key read takes no lock: the published set is read lock-free once it has been seen.
#[test]
fn key_reads_take_no_lock_in_steady_state() {
    let epoch = KeyEpoch::new();
    let set = Arc::new(keys());
    let reads = std::cell::Cell::new(0);
    for _ in 0..READS {
        let observed = epoch
            .read(|| {
                reads.set(reads.get() + 1);
                Some(Arc::clone(&set))
            })
            .expect("cached set");
        assert!(Arc::ptr_eq(&observed, &set));
    }
    assert_eq!(reads.get(), 1, "the cache must not reread an unchanged set");
    epoch.advance();
    assert!(epoch
        .read(|| {
            reads.set(reads.get() + 1);
            None
        })
        .is_none());
    assert_eq!(reads.get(), 2, "publication invalidates the remembered set");
}

/// A rotation is visible to the very next read, on the publishing thread and on any other, and a set read
/// before it stays the old set.
#[test]
fn key_rotation_is_visible_at_once() {
    let p = Arc::new(provider(""));
    let before = p.keys().expect("held");
    assert!(Arc::ptr_eq(&before, &p.keys().expect("held")));
    p.hold_keys(JwkSet::default());
    let after = p.keys().expect("held");
    assert!(!Arc::ptr_eq(&before, &after));
    assert!(after.keys.is_empty());
    assert_eq!(before.keys.len(), 1);
    let other = Arc::clone(&p);
    let seen = std::thread::spawn(move || {
        let first = other.keys().expect("held");
        other.hold_keys(keys());
        let second = other.keys().expect("held");
        (first.keys.len(), second.keys.len())
    })
    .join()
    .expect("thread");
    assert_eq!(seen, (0, 1));
    assert_eq!(p.keys().expect("held").keys.len(), 1);
}

/// Two providers on one thread never see each other's keys.
#[test]
fn key_reads_do_not_cross_providers() {
    let a = (KeyEpoch::new(), Arc::new(keys()));
    let b = (KeyEpoch::new(), Arc::new(JwkSet::default()));
    let mut reads = 0;
    for _ in 0..READS {
        for (epoch, set) in [&a, &b] {
            let observed = epoch
                .read(|| {
                    reads += 1;
                    Some(Arc::clone(set))
                })
                .expect("held");
            assert!(Arc::ptr_eq(&observed, set));
        }
    }
    assert_eq!(reads, 2, "one locked read per provider");
}

/// Key selection: every key sharing a `kid`, in document order; a kidless token gets the one usable key of its
/// algorithm; an unknown kid or algorithm gets none.
#[test]
fn key_selection_is_unchanged() {
    let doc = r#"{"keys":[
        {"kty":"RSA","kid":"dup","n":"$modulus","e":"AQAB"},
        {"kty":"RSA","kid":"other","n":"$modulus","e":"AQAB"},
        {"kty":"RSA","kid":"dup","n":"$modulus","e":"AQAB"}]}"#;
    let set = parse_fixture_keys(doc).expect("parses").set;
    let dup: Vec<_> = set.select(Some("dup"), "RS256").collect();
    assert_eq!(dup.len(), 2);
    assert!(std::ptr::eq(dup[0], &set.keys[0]) && std::ptr::eq(dup[1], &set.keys[2]));
    assert_eq!(set.select(Some("nope"), "RS256").count(), 0);
    assert_eq!(
        set.select(None, "RS256").count(),
        0,
        "three usable keys: none is lone"
    );
    let single =
        parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"a","n":"$modulus","e":"AQAB"}]}"#)
            .expect("parses")
            .set;
    assert_eq!(single.select(None, "RS256").count(), 1);
    assert_eq!(single.select(None, "ES256").count(), 0);
    assert_eq!(single.select(None, "PS256").count(), 0);
}
/// `key_ops` is read once at parse: a key that names `verify` (or none) verifies, one that does not is refused.
#[test]
fn key_ops_decide_fitness_once() {
    for (ops, fit) in [
        ("", true),
        (r#","key_ops":null"#, true),
        (r#","key_ops":["verify"]"#, true),
        (r#","key_ops":["sign","verify"]"#, true),
        (r#","key_ops":["sign"]"#, false),
        (r#","key_ops":[]"#, false),
    ] {
        let doc =
            format!(r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"{ops}}}]}}"#);
        let set = parse_fixture_keys(&doc).expect("parses").set;
        let verdict = set.keys[0].unfit("RS256");
        assert_eq!(verdict.is_none(), fit, "{ops}");
        if !fit {
            assert_eq!(verdict, Some(Why::KeyOps), "{ops}");
        }
    }
}

/// A rotation releases the retired key set: a thread's remembered read never keeps it alive once a new set is
/// published, so the old keys are freed with the provider's own reference.
#[test]
fn a_rotation_releases_the_retired_key_set() {
    let p = provider("");
    let before = p.keys().expect("held");
    // A second read on this thread is served from its remembered entry.
    assert!(Arc::ptr_eq(&before, &p.keys().expect("held")));
    p.hold_keys(JwkSet::default());
    assert_eq!(
        Arc::strong_count(&before),
        1,
        "only this test still holds the retired set"
    );
}

/// A refusal whose words are fixed text states them as borrowed text: no allocation for the reason.
#[test]
fn fixed_refusal_words_are_not_allocated() {
    use std::borrow::Cow;
    let expired = jwt(
        HEADER,
        &format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"u","exp":1}}"#),
        GOOD_SIG,
    );
    let crit = jwt(
        r#"{"alg":"RS256","kid":"k1","crit":["x"],"x":1}"#,
        &claims(""),
        GOOD_SIG,
    );
    for token in [expired, crit] {
        let Verdict::Rejected { why, .. } = judged(&token).unwrap() else {
            panic!("expected a rejection");
        };
        assert!(matches!(why, Cow::Borrowed(_)), "{why}");
    }
}

/// JWT JSON scratch stays inline up to `INLINE_JWT_SCRATCH` bytes and spills to `SecureVec` past
/// that boundary, with identical claim decoding across both paths.
#[test]
fn jwt_payload_scratch_covers_inline_boundary_and_spill_fallback() {
    use crate::credential_json::{Scratch, INLINE_JWT_SCRATCH};

    for len in [0, 1, 64, INLINE_JWT_SCRATCH] {
        let mut scratch = Scratch::<INLINE_JWT_SCRATCH>::zeroed(len);
        assert!(scratch.is_inline(), "len {len} should stay inline");
        let slice = scratch.as_mut_slice();
        assert_eq!(slice.len(), len);
        assert!(slice.iter().all(|&b| b == 0));
        slice.fill(0x5a);
    }

    for len in [INLINE_JWT_SCRATCH + 1, INLINE_JWT_SCRATCH + 512] {
        let mut scratch = Scratch::<INLINE_JWT_SCRATCH>::zeroed(len);
        assert!(!scratch.is_inline(), "len {len} should spill");
        let slice = scratch.as_mut_slice();
        assert_eq!(slice.len(), len);
        assert!(slice.iter().all(|&b| b == 0));
        slice.fill(0x5a);
    }

    // Exercise escaped claims at exact inline boundary, just below, and spilled above.
    let prefix = format!(
        r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","s\u0075b":"user-1","exp":1900000000,"n\u0061me":"A\u0020B","pad":""#
    );
    let suffix = r#""}"#;
    let base_len = prefix.len() + suffix.len();
    assert!(base_len < INLINE_JWT_SCRATCH);

    for target_len in [
        base_len,
        INLINE_JWT_SCRATCH - 1,
        INLINE_JWT_SCRATCH,
        INLINE_JWT_SCRATCH + 1,
        INLINE_JWT_SCRATCH + 1024,
    ] {
        let pad = "p".repeat(target_len - base_len);
        let payload = format!("{prefix}{pad}{suffix}");
        assert_eq!(payload.len(), target_len);
        let token = jwt(HEADER, &payload, GOOD_SIG);
        let Verdict::Identity(identity) = judged(&token).expect("a verdict") else {
            panic!("expected verified identity for payload len {target_len}");
        };
        assert_eq!(
            identity.subject,
            "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1"
        );
        assert_eq!(identity.name.as_deref(), Some("A B"));
        assert_eq!(identity.expires_at, 1_900_000_000);

        // Malformed JSON at the same sizes returns NotMine cleanly on both inline and spill paths.
        let bad_payload = format!("{{{pad}");
        let bad_token = jwt(HEADER, &bad_payload, GOOD_SIG);
        assert!(
            matches!(judged(&bad_token), Ok(Verdict::NotMine(_))),
            "malformed payload len {}",
            bad_payload.len()
        );
    }
}
