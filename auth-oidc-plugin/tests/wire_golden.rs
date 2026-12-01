// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open with its key and discovery fetches, every verify, the login's two steps, refresh)
//! was recorded from the image before its port to the typed interface, and the image must answer exactly it. A
//! changed byte fails here with the transcript.

mod golden;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{Reply, Writer};
use golden::{need_res, AuthCall};

const ISSUER: &str = "https://idp.example.com";
const AUDIENCE: &str = "api://busbar";
const NOW: u64 = 1_800_000_000;
const MODULUS: &str = "v72sK3W5cn0JMv7fC9zkYnpJqUC8x3ENI31MaTkPXlXR7GLY7Tj6x-uHap1CPFOGNzHL1UUJNBTE7p2ubi-L0Ot8Tut_3o6KxCFppXFdua8bz8GK85y9LsJB9BCw7ZRDN_1IJTEzxVGy4HunOFmuuguXUhzVzb1DfICcMsxVwLWaqxD11OTwvQHc3OeqBTGoh6oL8Xf-5-8iPHsU8N_vAnSqUAi7WtUiU_y8Py-hVmu3U7gHtXaBtJCS3dV3qaCWnXHrLpEydp4eZkfEHU-_FBJmlXot_Oi-E-rRcztQECcCvvhGNloZv1sAneBuhN-RxGcXlYAUcMUMbhrT_nXpPw";
const DISCOVERY: &str = r#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token"}"#;
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const FULL: &[u8] = br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token","client_secret":{"$secret":5},"jwks_ttl_secs":900}"#;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A compact JWS the deterministic host verifies: its signature is its signing input.
fn jwt(header: &str, payload: &str) -> String {
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    format!("{input}.{}", b64(input.as_bytes()))
}

fn claims(iss: &str, exp: u64, extra: &str) -> String {
    format!(r#"{{"iss":"{iss}","aud":"{AUDIENCE}","sub":"user-1","exp":{exp}{extra}}}"#)
}

fn has(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

fn jwks() -> String {
    format!(r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{MODULUS}","e":"AQAB"}}]}}"#)
}

fn json(body: &str) -> Vec<u8> {
    need_res(
        op::FETCH,
        0,
        200,
        body.as_bytes(),
        &[("content-type", b"application/json")],
    )
}

/// The provider and the secret store, answered by what the NEED asks for.
fn provider(need: &[u8]) -> Vec<u8> {
    if has(need, b"openid-configuration") {
        json(DISCOVERY)
    } else if has(need, b"/token") {
        let id = jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims(
                ISSUER,
                1_900_000_000,
                r#","iat":1800000000,"nonce":"nonce-1","name":"Ada","groups":["g1","g2"]"#,
            ),
        );
        json(&format!(
            r#"{{"access_token":"at","refresh_token":"rt","id_token":"{id}","token_type":"Bearer"}}"#
        ))
    } else if has(need, b"/keys") {
        json(&jwks())
    } else if has(need, b"https://") {
        need_res(op::FETCH, 0, 404, b"", &[])
    } else {
        need_res(op::SECRET, 0, 0, b"s3cret & more", &[])
    }
}

fn down(_: &[u8]) -> Vec<u8> {
    need_res(op::FETCH, need_status::DENIED, 0, b"", &[])
}

fn records(fill: &[(u16, &[u8])]) -> Vec<u8> {
    let mut r = Reply::new();
    for (tag, body) in fill {
        r.put(*tag, body).expect("room");
    }
    r.as_bytes().to_vec()
}

fn sealed(issuer: &str, verifier: &str) -> Vec<u8> {
    let mut state = u16::try_from(issuer.len()).unwrap().to_be_bytes().to_vec();
    state.extend_from_slice(issuer.as_bytes());
    state.extend_from_slice(verifier.as_bytes());
    state
}

fn verify<'a>(headers: &'a [(&'a str, &'a [u8])]) -> AuthCall<'a> {
    AuthCall::Verify {
        method: "GET",
        path: "/v1/x",
        authority: "api.example",
        headers,
        body: b"",
        issued: b"",
        flags: 0,
        now_s: NOW,
    }
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let good = format!(
        "Bearer {}",
        jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims(
                ISSUER,
                1_900_000_000,
                r#","name":"Ada","groups":["g1","g2"]"#
            )
        )
    );
    let other_issuer = format!(
        "Bearer {}",
        jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims("https://other.example", 1_900_000_000, "")
        )
    );
    let expired = format!(
        "Bearer {}",
        jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims(ISSUER, 1_700_000_000, "")
        )
    );
    let unknown_kid = format!(
        "Bearer {}",
        jwt(
            r#"{"alg":"RS256","kid":"zz"}"#,
            &claims(ISSUER, 1_900_000_000, "")
        )
    );
    let bad_sig = {
        let t = jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            &claims(ISSUER, 1_900_000_000, ""),
        );
        format!("Bearer {}x", &t[..t.rfind('.').unwrap() + 1]) // a signature of other bytes
    };
    let wrong_aud = format!(
        "Bearer {}",
        jwt(
            r#"{"alg":"RS256","kid":"k1"}"#,
            r#"{"iss":"https://idp.example.com","aud":"other","sub":"u","exp":1900000000}"#
        )
    );
    let h = |v: &str| -> Vec<u8> { v.as_bytes().to_vec() };
    let (good, other_issuer, expired, unknown_kid, bad_sig, wrong_aud) = (
        h(&good),
        h(&other_issuer),
        h(&expired),
        h(&unknown_kid),
        h(&bad_sig),
        h(&wrong_aud),
    );
    let g = [("authorization", &good[..])];
    let o = [("authorization", &other_issuer[..])];
    let e = [("authorization", &expired[..])];
    let k = [("authorization", &unknown_kid[..])];
    let b = [("authorization", &bad_sig[..])];
    let w = [("authorization", &wrong_aud[..])];
    let junk = [("authorization", &b"Bearer not-a-jwt"[..])];
    let basic = [("authorization", &b"Basic dTpw"[..])];
    let two = [("authorization", &good[..]), ("authorization", &good[..])];
    let begin = records(&[
        (atag::L_RETURN_TO, b"/console"),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_STATE_KEY, b"state-key"),
        (atag::L_NONCE, b"nonce-1"),
        (atag::L_SCOPE, b"email"),
    ]);
    let begin_missing = records(&[(atag::L_STATE_KEY, b"state-key")]);
    let state = sealed(ISSUER, RFC_VERIFIER);
    let complete = records(&[
        (atag::L_CALLBACK_QUERY, b"code=abc%20123&state=state-key"),
        (atag::L_STATE, &state),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_NONCE, b"nonce-1"),
    ]);
    let denied = records(&[
        (
            atag::L_CALLBACK_QUERY,
            b"error=access_denied&state=state-key",
        ),
        (atag::L_STATE, &state),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_NONCE, b"nonce-1"),
    ]);
    let wrong_nonce = records(&[
        (atag::L_CALLBACK_QUERY, b"code=abc&state=state-key"),
        (atag::L_STATE, &state),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_NONCE, b"nonce-2"),
    ]);
    let bad_state = records(&[
        (atag::L_CALLBACK_QUERY, b"code=abc&state=state-key"),
        (atag::L_STATE, b"junk"),
        (atag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        (atag::L_NONCE, b"nonce-1"),
    ]);
    let connect = records(&[(atag::L_CONNECT, b"up")]);
    // A body that does not frame as records, and a text record that is not UTF-8: both R_INVALID.
    let malformed = vec![0xff, 0x01, 0x02];
    let not_utf8 = records(&[(atag::L_STATE_KEY, &[0xff, 0xfe][..])]);
    let calls = [
        verify(&g),
        verify(&[]),
        verify(&basic),
        verify(&junk),
        verify(&o),
        verify(&e),
        verify(&k),
        verify(&b),
        verify(&w),
        verify(&two),
        AuthCall::Login(aw::LOGIN_BEGIN, begin.clone()),
        AuthCall::Login(aw::LOGIN_BEGIN, begin_missing),
        AuthCall::Login(aw::LOGIN_BEGIN, connect),
        AuthCall::Login(aw::LOGIN_COMPLETE, complete.clone()),
        AuthCall::Login(aw::LOGIN_COMPLETE, denied),
        AuthCall::Login(aw::LOGIN_COMPLETE, wrong_nonce),
        AuthCall::Login(aw::LOGIN_COMPLETE, bad_state),
        AuthCall::Login(aw::LOGIN_CREDENTIAL, Vec::new()),
        AuthCall::Login(aw::LOGIN_BEGIN, malformed),
        AuthCall::Login(aw::LOGIN_BEGIN, not_utf8),
        AuthCall::Refresh,
    ];
    let plugin = &busbar_auth_oidc::PLUGIN;
    let mut wire = golden::auth(plugin, FULL, &calls, provider);
    // The issuer alone: discovery and the key set at open, the authorization endpoint stated, a login and a refresh.
    let issuer_only = br#"{"issuer":"https://idp.example.com","audience":"api://busbar"}"#;
    wire += &golden::auth(
        plugin,
        issuer_only,
        &[
            verify(&g),
            AuthCall::Login(aw::LOGIN_BEGIN, begin),
            AuthCall::Refresh,
        ],
        provider,
    );
    // An older settings shape: the retired key is dropped and the canonical bag handed back.
    let older = br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys","jwks_min_refetch_secs":30,"scopes":["groups"]}"#;
    wire += &golden::auth(plugin, older, &[verify(&g)], provider);
    // The provider unreachable: a key URL configured (open survives) and none (open refused).
    wire += &golden::auth(plugin, FULL, &[verify(&g), AuthCall::Refresh], down);
    wire += &golden::auth(plugin, issuer_only, &[], down);
    // Refused settings.
    for bad in [
        &br#"{}"#[..],
        br#"{"issuer":"http://plain.example","audience":"a"}"#,
        br#"not json"#,
    ] {
        wire += &golden::auth(plugin, bad, &[], provider);
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
