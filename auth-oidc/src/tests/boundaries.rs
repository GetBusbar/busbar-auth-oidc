// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What crosses the host boundary: egress class, signed bytes, refresh fallbacks and outage facts.

use super::*;

const PRIVATE_TOKEN: &str = "https://10.0.0.7:8443/token";
const PUBLIC_TOKEN: &str = "https://tokens.idp-cdn.example/token";

fn exchange(host: &Host, p: &Provider) -> Result<Reply, Fail> {
    run_login(
        host,
        p,
        auth::LOGIN_COMPLETE,
        &complete_input(b"code=c", b"nonce-1", ISSUER),
    )
}

fn guarded_host(p: &Provider) -> Host {
    Host {
        guard: Some(p.config().operator_fetches()),
        secret: Some(b"s3cret".to_vec()),
        ..Host::new()
    }
}

#[test]
fn a_token_endpoint_the_operator_did_not_write_gets_no_operator_egress() {
    let discovering = |extra: &str, url: &str| {
        let p = provider(&format!(r#","client_secret":{{"$secret":5}}{extra}"#));
        let metadata = Host::new();
        metadata.answer(
            200,
            &[],
            &DISCOVERY.replace("https://idp.example.com/token", url),
        );
        block_on(p.warm_discovery(&metadata)).unwrap();
        p
    };
    for extra in ["", r#","ca_cert_pem":{"$trust":4}"#] {
        let p = discovering(extra, PRIVATE_TOKEN);
        let host = guarded_host(&p);
        let fail = exchange(&host, &p).unwrap_fail();
        assert_eq!(
            (fail.code(), fail.error()),
            (refused::R_DENIED, errors::DESTINATION_REFUSED)
        );
        let sent = host.sent();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            (sent[0].url.as_str(), sent[0].egress),
            (PRIVATE_TOKEN, egress::DEFAULT)
        );

        let p = discovering(extra, PUBLIC_TOKEN);
        let host = guarded_host(&p);
        host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
        exchange(&host, &p).unwrap();
        let sent = host.sent();
        assert_eq!(
            (sent[0].url.as_str(), sent[0].egress),
            (PUBLIC_TOKEN, egress::DEFAULT)
        );
    }

    // The same private address is reachable once the operator writes it.
    let p = provider(&format!(r#","token_endpoint":"{PRIVATE_TOKEN}""#));
    let host = guarded_host(&p);
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    exchange(&host, &p).unwrap();
    assert_eq!(host.sent()[0].egress, egress::OPERATOR_INFRASTRUCTURE);
}

#[test]
fn the_host_checks_the_signature_over_the_encoded_header_and_payload() {
    for (header, set) in [
        (HEADER, keys()),
        (
            r#"{"alg":"ES256","kid":"e"}"#,
            ec_key_set("e", "P-256", &[1; 32]),
        ),
    ] {
        let host = Host::new();
        let token = jwt(header, &claims(""), GOOD_SIG);
        judge(&host, Some(&set), &bearer(), &token, NOW).unwrap();
        let (signing_input, _) = token.rsplit_once('.').unwrap();
        assert_eq!(host.messages(), [signing_input.as_bytes()], "{header}");
    }
}

#[test]
fn a_refresh_still_rotates_the_keys_while_discovery_is_down() {
    let rotated = r#"{"keys":[{"kty":"RSA","kid":"rotated","n":"$modulus","e":"AQAB"}]}"#
        .replace("$modulus", test_modulus!());
    let configured = r#","jwks_url":"https://idp.example.com/keys""#;
    for extra in ["", configured] {
        let p = provider(extra);
        let host = Host::new();
        // Without a configured URL, the key source is the one discovered before the outage.
        if extra.is_empty() {
            host.answer(200, &[], DISCOVERY);
            block_on(p.warm_discovery(&host)).unwrap();
        }
        host.answer(200, &[], &rotated)
            .unreachable(NeedErr::Unavailable);
        block_on(p.refresh(&host)).unwrap();
        assert!(host
            .sent()
            .iter()
            .any(|req| req.url == "https://idp.example.com/keys"));
        let held = p.keys().unwrap();
        assert_eq!(held.keys[0].kid.as_deref(), Some("rotated"), "{extra}");
        assert!(host
            .logs()
            .iter()
            .any(|line| line.contains("the discovery document could not be refreshed")));
    }

    // With no key source at all, the outage is the answer and the held keys stay.
    let p = provider("");
    let held = p.keys().unwrap();
    let host = Host::new();
    host.unreachable(NeedErr::Unavailable)
        .answer(200, &[], &rotated);
    assert_eq!(
        block_on(p.refresh(&host)).unwrap_fail().code(),
        failed::F_UNAVAILABLE
    );
    assert_eq!(host.sent().len(), 1);
    assert!(Arc::ptr_eq(&p.keys().unwrap(), &held));
}

#[test]
fn an_http_date_retry_after_needs_a_sane_host_clock_and_delay_seconds_do_not() {
    // 90 seconds after NOW.
    let date = "Fri, 15 Jan 2027 08:01:30 GMT";
    let before_floor = u64::try_from(CLOCK_SANITY_FLOOR_UNIX).unwrap() - 1;
    let p = provider(WIRED);
    for (now, header, expected) in [
        (NOW, date, Some(90)),
        (before_floor, date, None),
        (0, date, None),
        (0, "120", Some(120)),
    ] {
        let host = Host { now, ..Host::new() };
        host.answer(503, &[("retry-after", header)], "busy");
        let fail = exchange(&host, &p).unwrap_fail();
        assert_eq!(fail.code(), failed::F_UPSTREAM);
        let told = fail
            .facts()
            .find(|(key, _)| *key == fact::FACT_RETRY_AFTER_S)
            .map(|(_, seconds)| seconds);
        assert_eq!(told, expected, "{header} at {now}");
    }
}

#[test]
fn a_header_typ_with_a_character_across_the_media_prefix_boundary_is_an_unknown_type() {
    // The `application/` prefix is 12 bytes, and byte 12 falls inside the last character here.
    for typ in ["aaaaaaaaaaaé", "applicationé"] {
        assert!(!typ.is_char_boundary(12));
        let header = format!(r#"{{"alg":"RS256","kid":"k1","typ":"{typ}"}}"#);
        let token = jwt(&header, &claims(""), GOOD_SIG);
        assert!(matches!(judged(&token), Ok(Verdict::Identity(_))), "{typ}");
    }
}
