// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Redirect SSRF refusal and end-to-end browser sign-in tests over the scripted host.

#![allow(non_snake_case)] // Test names use `promise_<subject>__<clause>` convention.

use super::*;

const FORBIDDEN_TARGETS: &[&str] = &[
    "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
    "http://[fd00:ec2::254]/latest/meta-data/",
    "http://[fe80::1]/keys",
    "https://10.0.0.5/keys",
    "https://172.16.4.2/keys",
    "https://192.168.1.10/keys",
    "https://127.0.0.1/keys",
    "https://[::1]/keys",
    "https://localhost/keys",
];

fn assert_hop_refused(fail: &Fail, host: &Host, asked: &str, target: &str) {
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM),
        "redirect to {target}: {}",
        fail.text()
    );
    assert!(
        fail.facts().any(|f| f == (fact::FACT_BACKEND_STATUS, 302)),
        "redirect to {target}: the redirect status is the backend status"
    );
    let sent = host.sent();
    assert_eq!(
        sent.iter().map(|s| s.url.as_str()).collect::<Vec<_>>(),
        [asked],
        "redirect to {target}: one request, to the URL asked, no second hop"
    );
    assert!(
        sent.iter().all(|s| s.url != target),
        "redirect to {target} was dialled"
    );
}

#[test]
fn promise_redirect_hop__discovery_redirect_to_private_loopback_or_metadata_is_refused_and_never_dialled(
) {
    for &target in FORBIDDEN_TARGETS {
        let oidc = plugin("");
        let host = Host::new();
        host.answer(302, &[("location", target)], "");
        let fail = block_on(oidc.warm(&host)).unwrap_fail();
        assert_hop_refused(
            &fail,
            &host,
            "https://idp.example.com/.well-known/openid-configuration",
            target,
        );
        assert!(oidc.provider.discovered().is_none(), "redirect to {target}");
        assert!(oidc.provider.keys().is_none(), "redirect to {target}");
    }
}

#[test]
fn promise_redirect_hop__key_set_redirect_to_private_loopback_or_metadata_is_refused_and_never_dialled(
) {
    for &target in FORBIDDEN_TARGETS {
        let oidc = keyed_plugin("");
        let host = Host::new();
        host.answer(302, &[("location", target)], "");
        let fail = block_on(oidc.refreshed(&host)).unwrap_fail();
        assert_hop_refused(&fail, &host, "https://idp.example.com/keys", target);
        assert!(oidc.provider.keys().is_none(), "redirect to {target}");
    }
}

#[test]
fn promise_redirect_hop__a_redirect_status_of_any_kind_never_leads_to_a_second_request() {
    for status in [301_u16, 302, 303, 307, 308] {
        let oidc = keyed_plugin("");
        let host = Host::new();
        host.answer(
            status,
            &[("location", "http://169.254.169.254/latest/meta-data/")],
            "",
        );
        let fail = block_on(oidc.refreshed(&host)).unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM),
            "status {status}"
        );
        assert!(fail
            .facts()
            .any(|f| f == (fact::FACT_BACKEND_STATUS, u64::from(status))));
        assert_eq!(host.sent().len(), 1, "status {status}: no second hop");
    }
}

#[test]
fn promise_idp_sign_in__begin_then_complete_answers_the_verified_identity_and_groups() {
    let p = provider(&format!(
        r#","client_id":"{BROWSER_CLIENT_ID}","role_claim":"groups"{WIRED}"#
    ));
    let host = Host::new();

    let begun = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap();
    let url = texts(&begun, auth::tag::REDIRECT).remove(0);
    assert!(
        url.starts_with("https://idp.example.com/authorize?"),
        "{url}"
    );
    assert!(url.contains("&state=state-key&"), "{url}");
    assert!(url.ends_with("&nonce=nonce-1"), "{url}");
    let state = bodies(&begun, auth::tag::STATE).remove(0);
    assert!(
        host.sent().is_empty(),
        "BEGIN sends nothing to the provider"
    );

    let token = jwt(
        HEADER,
        &claims_for_audience(
            BROWSER_CLIENT_ID,
            r#","nonce":"nonce-1","iat":1800000000,"groups":["developers","team-a"]"#,
        ),
        GOOD_SIG,
    );
    host.answer(200, &[], &token_answer(&token));
    let reply = run_login(
        &host,
        &p,
        auth::LOGIN_COMPLETE,
        &complete_with_state(b"code=c", b"nonce-1", &state),
    )
    .unwrap();
    assert_eq!(
        texts(&reply, tag::ID_SUBJECT),
        ["oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1"]
    );
    assert_eq!(texts(&reply, tag::ID_GROUP), ["developers", "team-a"]);
    let sent = host.sent();
    assert_eq!(
        (sent.len(), sent[0].method.as_str(), sent[0].url.as_str()),
        (1, "POST", "https://idp.example.com/token")
    );

    let host = Host::new();
    let forged = jwt(
        HEADER,
        &claims_for_audience(BROWSER_CLIENT_ID, r#","nonce":"nonce-1","iat":1800000000"#),
        b"forged",
    );
    host.answer(200, &[], &token_answer(&forged));
    let forged_login = run_login(
        &host,
        &p,
        auth::LOGIN_COMPLETE,
        &complete_with_state(b"code=c", b"nonce-1", &state),
    );
    assert_eq!(
        forged_login.unwrap_fail().code(),
        refused::R_DENIED,
        "an unverified ID token admits no identity"
    );
}
