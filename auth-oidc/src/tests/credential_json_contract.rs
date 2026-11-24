// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn jwt_claims_select_last_display_name() {
    let token = good_token(r#","name":"Spring Catalog","n\u0061me":"Summer Catalog""#);
    let Verdict::Identity(identity) = judged(&token).expect("a verdict") else {
        panic!("expected test identity");
    };
    assert_eq!(identity.name.as_deref(), Some("Summer Catalog"));
}

#[test]
fn nonce_binding_selects_last_decoded_key_and_keeps_full_document_rules() {
    for (payload, expected) in [
        (r#"{"nonce":"nonce-1","nonce":"other"}"#, false),
        (r#"{"n\u006fnce":"nonce-\u0031"}"#, true),
        (r#"{"nonce":"nonce-1","nonce":null}"#, false),
        (r#"{"nonce":"nonce-1","nonce":7}"#, false),
        (r#"{"nonce":"other","nonce":"nonce-1"}"#, true),
        (r#"{"nonce":"nonce-1","unused":"bad\q"}"#, false),
        (r#"{"nonce":"nonce-1"} trailing"#, false),
        ("[]", false),
    ] {
        assert_eq!(
            nonce_binds(&jwt(HEADER, payload, GOOD_SIG), "nonce-1").unwrap_or(false),
            expected
        );
    }
}

#[test]
fn header_selection_uses_last_key_and_keeps_critical_extension_shapes() {
    for (header, alg, kid) in [
        (
            r#"{"alg":"RS256","a\u006cg":"ES256","kid":"earlier","kid":null}"#,
            "ES256",
            None,
        ),
        (
            r#"{"a\u006cg":"ES256","kid":"k\u0031","crit":null}"#,
            "ES256",
            Some("k1"),
        ),
    ] {
        let token = jwt(header, &claims(""), GOOD_SIG);
        let parts = crate::jwt::split_signed(&token).expect("accepted header shape");
        assert_eq!(std::str::from_utf8(&parts.header.alg).unwrap(), alg);
        assert_eq!(
            parts
                .header
                .kid
                .as_deref()
                .map(|s| std::str::from_utf8(s).unwrap()),
            kid
        );
        assert!(!parts.header.crit);
    }
    for header in [
        r#"{"alg":"RS256","alg":null}"#,
        r#"{"alg":"RS256","kid":"k1","kid":7}"#,
        r#"{"alg":"RS256","crit":["exp",7]}"#,
        r#"{"alg":"RS256","crit":false}"#,
        r#"{"alg":"RS256","unknown":"bad\q"}"#,
        r#"{"alg":"RS256"} trailing"#,
    ] {
        assert!(crate::jwt::split_signed(&jwt(header, &claims(""), GOOD_SIG)).is_err());
    }
}

#[test]
fn claims_route_by_last_issuer_and_keep_numeric_date_rounding() {
    let configured_last = format!(r#"{{"iss":"https://other.example","iss":"{ISSUER}"}}"#);
    assert_eq!(
        rejected_code(judged(&jwt(HEADER, &configured_last, GOOD_SIG))),
        auth::BAD_CREDENTIAL
    );
    let null_last = format!(r#"{{"iss":"{ISSUER}","iss":null}}"#);
    assert!(matches!(
        judged(&jwt(HEADER, &null_last, GOOD_SIG)),
        Ok(Verdict::NotMine(_))
    ));
    let other_last = claims(
        r#","i\u0073s":"https://other.example","exp":0,"unused":123456789012345678901234567890"#,
    );
    assert!(matches!(
        judged(&jwt(HEADER, &other_last, GOOD_SIG)),
        Ok(Verdict::NotMine(why)) if why.contains("https://other.example")
    ));
    for (exp, nbf, expected) in [
        ("1900000000.75", "null", None),
        ("1900000000", "1800000060.0", None),
        ("1900000000", "1800000060.1", Some(auth::BAD_CREDENTIAL)),
        ("1799999940.9", "null", Some(auth::EXPIRED)),
        ("\"1900000000\"", "null", Some(auth::BAD_CREDENTIAL)),
        ("null", "null", Some(auth::BAD_CREDENTIAL)),
    ] {
        let payload = format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-1","exp":{exp},"nbf":{nbf}}}"#
        );
        let result = judged(&jwt(HEADER, &payload, GOOD_SIG));
        if let Some(code) = expected {
            assert_eq!(rejected_code(result), code);
        } else {
            let Verdict::Identity(identity) = result.unwrap() else {
                panic!("expected identity")
            };
            assert_eq!(identity.expires_at, 1_900_000_000);
        }
    }
}

#[test]
fn nonce_and_header_unknown_contents_keep_native_depth_acceptance() {
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(|| {
            for depth in [0, 1, 16, 252, 253, 254, 255, 256] {
                let nested = format!("{}null{}", "[".repeat(depth), "]".repeat(depth));
                let header = format!(r#"{{"alg":"RS256","unknown":{nested}}}"#);
                let payload = format!(r#"{{"nonce":"nonce-1","unknown":{nested}}}"#);
                let header_native = sonic_rs::from_str::<Value>(&header).is_ok();
                let payload_native = sonic_rs::from_str::<Value>(&payload).is_ok();
                let token = jwt(&header, &payload, GOOD_SIG);
                assert_eq!(
                    crate::jwt::split_signed(&token).is_ok(),
                    header_native,
                    "depth {depth}"
                );
                assert_eq!(
                    nonce_binds(&token, "nonce-1").unwrap_or(false),
                    payload_native,
                    "depth {depth}"
                );
            }
        })
        .expect("isolated native depth corpus")
        .join()
        .expect("native depth corpus must not overflow");
}

#[test]
fn numeric_dates_keep_the_native_number_interpretation_at_range_boundaries() {
    for number in [
        "1900000000",
        "1900000000.0",
        "1.9e9",
        "1900000000.9999999999",
        "1799999940.9999999999",
        "-0",
        "-0.0",
        "-1",
        "9223372036854775807",
        "9223372036854775808",
        "18446744073709551615",
        "18446744073709551616",
        "-9223372036854775808",
        "-9223372036854775809",
        "1e400",
        "-1e400",
        "null",
        "true",
        "\"1900000000\"",
        "[]",
        "{}",
    ] {
        let payload =
            format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-1","exp":{number}}}"#);
        let actual = judged(&jwt(HEADER, &payload, GOOD_SIG)).unwrap();
        let legacy: Result<Value, _> = sonic_rs::from_str(&payload);
        let Ok(legacy) = legacy else {
            assert!(matches!(actual, Verdict::NotMine(_)), "{number}");
            continue;
        };
        match bearer().validate(&legacy, NOW as i64) {
            Ok(expected) => assert_eq!(actual, Verdict::Identity(expected), "{number}"),
            Err(Rejection::Expired) => assert!(
                matches!(
                    actual,
                    Verdict::Rejected {
                        code: auth::EXPIRED,
                        ..
                    }
                ),
                "{number}"
            ),
            Err(Rejection::Claims(_)) => assert!(
                matches!(
                    actual,
                    Verdict::Rejected {
                        code: auth::BAD_CREDENTIAL,
                        ..
                    }
                ),
                "{number}"
            ),
        }
    }
}
