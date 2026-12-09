// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests the rc1 promise suite binds (busbar-release signoff/suite), over the scripted host of `super`.
//!
//! * PROM-3061583add34bc20: a discovery or key-set answer that redirects to a private, loopback, link-local or cloud
//!   metadata destination is refused, and that destination is never dialled.
//! * PROM-f03189e5082059ab (the plugin's half): a browser sign-in at the identity provider, BEGIN then COMPLETE, ends
//!   in the verified identity core issues a self-serve key to.

#![allow(non_snake_case)] // promise_<what>__<clause> names: the double underscore separates the promise from its clause.

use super::*;

/// The destinations no discovery or key-set redirect may lead the plugin to: cloud metadata (IPv4 and the AWS IPv6
/// address), IPv6 link-local, private ranges, loopback literals and the `localhost` name.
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

/// What every refused redirect hop must show: the request failed as the provider not serving (FAILED `F_UPSTREAM`,
/// the redirect status as the backend status), exactly one request went out, to the URL that was asked, and the
/// redirect target was never dialled.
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
        // No key-set URL configured: the discovery document is required, so its failure is the boot's.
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
        let oidc = plugin(&format!(
            r#","jwks_url":"https://idp.example.com/keys"{WIRED}"#
        ));
        let host = Host::new();
        host.answer(302, &[("location", target)], "");
        let fail = block_on(oidc.refreshed(&host)).unwrap_fail();
        assert_hop_refused(&fail, &host, "https://idp.example.com/keys", target);
        assert!(oidc.provider.keys().is_none(), "redirect to {target}");
    }
}

#[test]
fn promise_redirect_hop__a_redirect_status_of_any_kind_never_leads_to_a_second_request() {
    // 301, 302, 303, 307 and 308 all carry a Location; none of them is a hop the plugin takes to a metadata host.
    for status in [301_u16, 302, 303, 307, 308] {
        let oidc = plugin(&format!(
            r#","jwks_url":"https://idp.example.com/keys"{WIRED}"#
        ));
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

    // BEGIN: the browser is sent to the identity provider's authorize endpoint with this login's state and nonce.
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

    // COMPLETE: the provider's code is exchanged and its signed ID token becomes the identity, with its groups.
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

    // A token the provider did not sign is no identity: nobody self-serves a key with it.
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
