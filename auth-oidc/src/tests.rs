// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests over a scripted host covering claims, JWKS, discovery, settings, verify, login, and refresh.

use std::collections::VecDeque;
use std::future::Future;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use busbar_plugin_sdk::auth;
use busbar_plugin_sdk::fail::{fact, failed, refused, Fail};
use busbar_plugin_sdk::host::{CryptoErr, Hash, Key, Sig};
use busbar_plugin_sdk::need::need::NeedErr;
use busbar_plugin_sdk::need::{egress, SecretHandle};
use busbar_plugin_sdk::records::{tag, Full, Records, Reply, Writer};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{Deny, Header, LoginRecord, Step as TypedStep};
use busbar_plugin_sdk::types::Status;
use sonic_rs::Value;

use crate::claims::{clock_or_fail_closed, Identity, Rejection, Verifier, CLOCK_SANITY_FLOOR_UNIX};
use crate::config::Config;
use crate::http::{errors, retry_after_at};
use crate::io::{Answer, Call, Crypto, Io};
use crate::jwks::JwkSet;
use crate::jwt::{Why, ALG_RS256};
use crate::keys::{parse_discovery, Provider};
use crate::login::{self, authorize_url, nonce_binds, scope_value, split_state};
use crate::verify::{judge, Verdict};
use crate::{migrate, Oidc};

// `Reply` deliberately omits `Debug` because it can carry secrets.
trait UnwrapFail {
    fn unwrap_fail(self) -> Fail;
}
impl<T> UnwrapFail for Result<T, Fail> {
    fn unwrap_fail(self) -> Fail {
        match self {
            Ok(_) => panic!("expected a failure, got a success"),
            Err(f) => f,
        }
    }
}

const ISSUER: &str = "https://idp.example.com";
const AUDIENCE: &str = "api://busbar";
const BROWSER_CLIENT_ID: &str = "browser-client";
const NOW: u64 = 1_800_000_000;
const GOOD_SIG: &[u8] = b"sig-ok";
// Public half of the RS256 key used by the plugin suite.
macro_rules! test_modulus {
    () => { "v72sK3W5cn0JMv7fC9zkYnpJqUC8x3ENI31MaTkPXlXR7GLY7Tj6x-uHap1CPFOGNzHL1UUJNBTE7p2ubi-L0Ot8Tut_3o6KxCFppXFdua8bz8GK85y9LsJB9BCw7ZRDN_1IJTEzxVGy4HunOFmuuguXUhzVzb1DfICcMsxVwLWaqxD11OTwvQHc3OeqBTGoh6oL8Xf-5-8iPHsU8N_vAnSqUAi7WtUiU_y8Py-hVmu3U7gHtXaBtJCS3dV3qaCWnXHrLpEydp4eZkfEHU-_FBJmlXot_Oi-E-rRcztQECcCvvhGNloZv1sAneBuhN-RxGcXlYAUcMUMbhrT_nXpPw" };
}
pub(crate) const JWKS: &str = concat!(
    r#"{"keys":[{"kty":"RSA","kid":"k1","n":""#,
    test_modulus!(),
    r#"","e":"AQAB"}]}"#,
);

fn parse_fixture_keys(template: &str) -> Result<crate::jwks::Parsed, &'static str> {
    JwkSet::parse(template.replace("$modulus", test_modulus!()).as_bytes())
}

const MALFORMED_JWKS: &str = r#"{"keys":[{"kty":"RSA","kid":"incomplete"},{"kty":"EC","kid":"short","crv":"P-256","x":"AQAB","y":"AQAB"}]}"#;
const DISCOVERY: &str = r#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token"}"#;
const UPDATED_DISCOVERY: &str = r#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/current-keys","authorization_endpoint":"https://idp.example.com/current-authorize"}"#;
const SPARSE_DISCOVERY: &str = r#"{"issuer":"https://idp.example.com"}"#;
const OFF_ORIGIN_DISCOVERY: &str =
    r#"{"issuer":"https://idp.example.com","jwks_uri":"https://keys.idp-cdn.example/certs"}"#;
const OFF_ORIGIN_JWKS: &str = "https://keys.idp-cdn.example/certs";
// RFC 7636 Appendix B PKCE test vector.
const RFC_OCTETS: [u8; 32] = [
    116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77,
    105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
];
const RFC_VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const RFC_CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

#[derive(Clone, Debug)]
struct Sent {
    method: String,
    accept: Vec<u8>,
    url: String,
    body: Vec<u8>,
    egress: u32,
    trust: u32,
}

struct Host {
    now: u64,
    answers: Mutex<VecDeque<Result<Answer, NeedErr>>>,
    sent: Mutex<Vec<Sent>>,
    secret: Option<Vec<u8>>,
    logs: Mutex<Vec<(u32, u16, String)>>,
    pause_calls: bool,
    pause_secret: bool,
    rng: Option<[u8; 32]>,
    digest_fails: bool,
    digested: Mutex<Vec<Vec<u8>>>,
    only_rsa_n: Option<Vec<u8>>,
    checks: Mutex<Vec<(Sig, SeenKey)>>,
    messages: Mutex<Vec<Vec<u8>>>,
    guard: Option<Vec<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SeenKey {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    EcPoint(Vec<u8>),
    Other,
}

impl Host {
    fn new() -> Self {
        Host {
            now: NOW,
            answers: Mutex::new(VecDeque::new()),
            sent: Mutex::new(Vec::new()),
            secret: None,
            logs: Mutex::new(Vec::new()),
            pause_calls: false,
            pause_secret: false,
            rng: Some(RFC_OCTETS),
            digest_fails: false,
            digested: Mutex::new(Vec::new()),
            only_rsa_n: None,
            checks: Mutex::new(Vec::new()),
            messages: Mutex::new(Vec::new()),
            guard: None,
        }
    }

    // Mirrors host destination policy: OPERATOR_INFRASTRUCTURE requires declared origin; other classes refuse private IPs.
    fn guard_refuses(&self, call: &Call<'_>) -> bool {
        let Some(declared) = &self.guard else {
            return false;
        };
        if call.egress == egress::OPERATOR_INFRASTRUCTURE {
            !declared.iter().any(|url| origin(url) == origin(call.url))
        } else {
            private_address(call.url)
        }
    }

    fn checks(&self) -> Vec<(Sig, SeenKey)> {
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn messages(&self) -> Vec<Vec<u8>> {
        self.messages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn digested(&self) -> Vec<Vec<u8>> {
        self.digested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn answer(&self, status: u16, headers: &[(&str, &str)], body: &str) -> &Self {
        let headers = headers
            .iter()
            .map(|(name, value)| ((*name).to_owned(), SecureVec::from(value.as_bytes())))
            .collect();
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Ok(Answer {
                status,
                headers,
                body: SecureVec::from(body.as_bytes()),
            }));
        self
    }

    fn unreachable(&self, e: NeedErr) -> &Self {
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Err(e));
        self
    }

    fn sent(&self) -> Vec<Sent> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn logs(&self) -> Vec<String> {
        self.logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(_, _, line)| line.clone())
            .collect()
    }
}

impl Crypto for Host {
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        let seen = match key {
            Key::Rsa { n, e } => SeenKey::Rsa {
                n: n.to_vec(),
                e: e.to_vec(),
            },
            Key::EcPoint(point) => SeenKey::EcPoint(point.to_vec()),
            _ => SeenKey::Other,
        };
        self.checks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((alg, seen));
        self.messages
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(message.to_vec());
        if let (Some(wanted), Key::Rsa { n, .. }) = (self.only_rsa_n.as_deref(), key) {
            if n != wanted {
                return Ok(false);
            }
        }
        Ok(signature == GOOD_SIG)
    }
}

impl Io for Host {
    fn now_s(&self) -> u64 {
        self.now
    }

    fn random_into(&self, buf: &mut [u8]) -> Result<(), CryptoErr> {
        let octets = self.rng.ok_or(CryptoErr::Rng)?;
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = octets[i % octets.len()];
        }
        Ok(())
    }

    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec, CryptoErr> {
        if self.digest_fails {
            return Err(CryptoErr::Rng);
        }
        self.digested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(data.to_vec());
        assert_eq!(hash, Hash::Sha256, "the PKCE challenge is S256");
        assert_eq!(
            data,
            RFC_VERIFIER.as_bytes(),
            "the scripted digest knows only the RFC 7636 verifier"
        );
        Ok(SecureVec::from(
            URL_SAFE_NO_PAD
                .decode(RFC_CHALLENGE)
                .expect("RFC challenge"),
        ))
    }

    async fn secret(&self, handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        let _ = handle;
        if self.pause_secret {
            yield_once().await;
        }
        self.secret
            .as_deref()
            .map(SecureVec::from)
            .ok_or(NeedErr::Absent)
    }

    async fn call(&self, call: &Call<'_>) -> Result<Answer, NeedErr> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Sent {
                method: call.method.to_owned(),
                accept: call
                    .headers
                    .iter()
                    .find(|(name, _)| *name == "accept")
                    .map(|(_, val)| val.to_vec())
                    .unwrap_or_default(),
                url: call.url.to_owned(),
                body: call.body.to_vec(),
                egress: call.egress,
                trust: call.trust.0,
            });
        if self.guard_refuses(call) {
            return Err(NeedErr::Denied);
        }
        if self.pause_calls {
            yield_once().await;
        }
        self.answers
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Err(NeedErr::Unavailable))
    }

    fn log(&self, level: u32, error: u16, msg: &str) {
        self.logs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((level, error, msg.to_owned()));
    }
}

fn origin(url: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(url).ok()?;
    Some((
        parsed.scheme().to_owned(),
        parsed.host_str()?.to_ascii_lowercase(),
        parsed.port_or_known_default()?,
    ))
}

fn private_address(url: &str) -> bool {
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        Some(url::Host::Ipv6(ip)) => {
            let head = ip.segments()[0];
            ip.is_loopback() || head & 0xfe00 == 0xfc00 || head & 0xffc0 == 0xfe80
        }
        _ => false,
    }
}

async fn yield_once() {
    let mut first = true;
    std::future::poll_fn(|cx| {
        if std::mem::take(&mut first) {
            cx.waker().wake_by_ref();
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn jwt(header: &str, payload: &str, signature: &[u8]) -> String {
    format!(
        "{}.{}.{}",
        b64(header.as_bytes()),
        b64(payload.as_bytes()),
        b64(signature)
    )
}

const HEADER: &str = r#"{"alg":"RS256","kid":"k1"}"#;

fn claims(extra: &str) -> String {
    claims_for_audience(AUDIENCE, extra)
}

fn claims_for_audience(audience: &str, extra: &str) -> String {
    format!(r#"{{"iss":"{ISSUER}","aud":"{audience}","sub":"user-1","exp":1900000000{extra}}}"#)
}

fn good_token(extra: &str) -> String {
    jwt(HEADER, &claims(extra), GOOD_SIG)
}

fn value(json: &str) -> Value {
    sonic_rs::from_str(json).expect("test JSON")
}

fn keys() -> JwkSet {
    JwkSet::parse(JWKS.as_bytes()).expect("test JWKS").set
}

fn settings(extra: &str) -> Config {
    let text = format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"{extra}}}"#);
    migrate::settle(text.as_bytes())
        .expect("test settings")
        .config
}

fn provider(extra: &str) -> Provider {
    let p = Provider::new(settings(extra));
    p.hold_keys(keys());
    p
}

fn bearer() -> Verifier {
    Verifier::new(ISSUER, AUDIENCE, "groups")
}

fn judged(token: &str) -> Result<Verdict, Fail> {
    judge(&Host::new(), Some(&keys()), &bearer(), token, NOW)
}

fn rejected_code(verdict: Result<Verdict, Fail>) -> Deny {
    match verdict.expect("a verdict") {
        Verdict::Rejected { code, .. } => code,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn a_token_for_this_issuer_and_audience_is_an_identity_with_its_expiry() {
    let Verdict::Identity(id) =
        judged(&good_token(r#","name":"Ada","groups":["g1","g2"]"#)).unwrap()
    else {
        panic!("not an identity");
    };
    assert_eq!(id.subject, "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1");
    assert_eq!(id.name.as_deref(), Some("Ada"));
    assert_eq!(id.groups, ["g1", "g2"]);
    assert_eq!(id.expires_at, 1_900_000_000);
}

#[test]
fn a_bearer_audience_must_contain_the_configured_audience() {
    let aud = |v: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","aud":{v},"sub":"s","exp":1900000000}}"#
        ))
    };
    assert!(bearer().validate(&aud(r#""api://busbar""#), 1).is_ok());
    assert!(bearer()
        .validate(&aud(r#"["other","api://busbar"]"#), 1)
        .is_ok());
    assert!(bearer().validate(&aud(r#""other""#), 1).is_err());
    assert!(bearer().validate(&aud(r#"["other"]"#), 1).is_err());
    assert!(bearer().validate(&aud(r#"["api://busbar",1]"#), 1).is_err());
    assert!(bearer()
        .validate(
            &value(&format!(
                r#"{{"iss":"{ISSUER}","sub":"s","exp":1900000000}}"#
            )),
            1
        )
        .is_err());
}

#[test]
fn an_id_token_trusts_only_the_client_as_audience_and_authorized_party() {
    let login = Verifier::for_id_token(ISSUER, AUDIENCE, "groups");
    let with = |audience_claims: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","sub":"s","iat":1,"exp":1900000000,{audience_claims}}}"#
        ))
    };
    for audience_claims in [
        r#""aud":"api://busbar""#,
        r#""aud":["api://busbar"]"#,
        r#""aud":["api://busbar","api://busbar"]"#,
        r#""aud":"api://busbar","azp":"api://busbar""#,
    ] {
        assert!(
            login.validate(&with(audience_claims), 1).is_ok(),
            "{audience_claims}"
        );
    }
    for audience_claims in [
        r#""aud":"other""#,
        r#""aud":["api://busbar","other"]"#,
        r#""aud":["api://busbar","other"],"azp":"api://busbar""#,
        r#""aud":["api://busbar",1]"#,
        r#""aud":"api://busbar","azp":"other""#,
        r#""aud":"api://busbar","azp":null"#,
    ] {
        assert!(
            login.validate(&with(audience_claims), 1).is_err(),
            "{audience_claims}"
        );
    }
}

#[test]
fn an_id_token_requires_numeric_issued_at_without_an_age_limit() {
    let login = Verifier::for_id_token(ISSUER, AUDIENCE, "groups");
    let now = 1_800_000_000;
    for tail in [r#","iat":1799999999"#, r#","iat":1.5"#] {
        assert!(login.validate(&value(&claims(tail)), now).is_ok(), "{tail}");
    }
    for tail in [
        "",
        r#","iat":"1799999999""#,
        r#","iat":null"#,
        r#","iat":true"#,
    ] {
        let claims = value(&claims(tail));
        assert!(login.validate(&claims, now).is_err(), "{tail}");
        assert!(bearer().validate(&claims, now).is_ok(), "{tail}");
    }
}

#[test]
fn bearer_verification_rejects_id_token_claims_and_types_while_allowing_nulls_and_nonce() {
    let now = 1_800_000_000;
    let b = bearer();
    let login = Verifier::for_id_token(ISSUER, AUDIENCE, "groups");

    for claim in ["at_hash", "c_hash", "s_hash"] {
        let raw = claims(&format!(r#","{claim}":"v","iat":1799999999"#));
        let doc = value(&raw);
        assert_eq!(
            b.validate(&doc, now),
            Err(Rejection::Claims(
                "ID token is not accepted as a bearer access token"
            )),
            "bearer must reject non-null {claim}"
        );
        let tok = jwt(HEADER, &raw, GOOD_SIG);
        assert_eq!(
            rejected_code(judged(&tok)),
            Deny::BadCredential,
            "judge must reject non-null {claim}"
        );

        let null_doc = value(&claims(&format!(r#","{claim}":null,"iat":1799999999"#)));
        assert!(
            b.validate(&null_doc, now).is_ok(),
            "bearer must accept {claim}: null"
        );
    }

    // `at_hash` must still be rejected even when `typ` is RFC 9068 `at+jwt`.
    let at_hdr = r#"{"alg":"RS256","kid":"k1","typ":"at+jwt"}"#;
    let at_hash_tok = jwt(
        at_hdr,
        &claims(r#","at_hash":"h-1","iat":1799999999"#),
        GOOD_SIG,
    );
    assert_eq!(
        rejected_code(judged(&at_hash_tok)),
        Deny::BadCredential,
        "bearer judge must reject at_hash even with typ=at+jwt"
    );

    // Login ID token verifier still accepts nonce and hash claims.
    let id_doc = value(&claims(
        r#","nonce":"n-1","at_hash":"h-1","iat":1799999999"#,
    ));
    assert!(login.validate(&id_doc, now).is_ok());

    // IdPs may copy `nonce` into `typ: JWT` (or untyped / `at+jwt`) access tokens; accept those.
    let nonce_payload = claims(r#","nonce":"n-1","iat":1799999999"#);
    for hdr in [
        HEADER.to_owned(),
        r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#.to_owned(),
        r#"{"alg":"RS256","kid":"k1","typ":"at+jwt"}"#.to_owned(),
        r#"{"alg":"RS256","kid":"k1","typ":"application/at+jwt"}"#.to_owned(),
        r#"{"alg":"RS256","kid":"k1","typ":null}"#.to_owned(),
    ] {
        let tok = jwt(&hdr, &nonce_payload, GOOD_SIG);
        assert!(
            matches!(judged(&tok), Ok(Verdict::Identity(_))),
            "header {hdr} with nonce must verify"
        );
    }
    // RFC 7515 §4.1.9: `typ` is a string, so any other shape is a malformed header.
    for typ in ["123", r#"["id+jwt"]"#, "{}", "true"] {
        let hdr = format!(r#"{{"alg":"RS256","kid":"k1","typ":{typ}}}"#);
        let tok = jwt(&hdr, &nonce_payload, GOOD_SIG);
        assert_eq!(
            rejected_code(judged(&tok)),
            Deny::BadCredential,
            "bearer judge must reject typ={typ}"
        );
    }
    let clean_payload = claims("");
    for id_typ in [
        "id_token",
        "id+jwt",
        "application/id+jwt",
        "secevent+jwt",
        "logout+jwt",
    ] {
        let hdr = format!(r#"{{"alg":"RS256","kid":"k1","typ":"{id_typ}"}}"#);
        let tok = jwt(&hdr, &clean_payload, GOOD_SIG);
        assert_eq!(
            rejected_code(judged(&tok)),
            Deny::BadCredential,
            "bearer judge must reject typ={id_typ}"
        );
    }
}

#[test]
fn bearer_verification_rejects_a_non_null_events_claim_whatever_the_typ() {
    let events =
        r#","iat":1799999999,"events":{"http://schemas.openid.net/event/backchannel-logout":{}}"#;
    for hdr in [
        HEADER,
        r#"{"alg":"RS256","kid":"k1","typ":"JWT"}"#,
        r#"{"alg":"RS256","kid":"k1","typ":"at+jwt"}"#,
    ] {
        let logout = jwt(hdr, &claims(events), GOOD_SIG);
        assert_eq!(
            rejected_code(judged(&logout)),
            Deny::BadCredential,
            "header {hdr} with an events claim must be refused"
        );
        let null_events = jwt(hdr, &claims(r#","events":null"#), GOOD_SIG);
        assert!(
            matches!(judged(&null_events), Ok(Verdict::Identity(_))),
            "header {hdr} with events: null must verify"
        );
    }
}

#[test]
fn an_id_token_requires_a_valid_subject_even_with_an_oid() {
    let login = Verifier::for_id_token(ISSUER, AUDIENCE, "groups");
    let oid_bearer = plugin(r#","subject_claim":"oid""#);
    let oid_provider = provider(&format!(r#","subject_claim":"oid"{WIRED}"#));
    let with = |tail: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","iat":1,"exp":1900000000{tail}}}"#
        ))
    };
    for tail in [
        String::new(),
        r#","sub":" \t""#.to_owned(),
        r#","sub":"é""#.to_owned(),
        r#","sub":123"#.to_owned(),
        format!(r#","sub":"{}""#, "s".repeat(256)),
    ] {
        let claims = with(&format!(r#","oid":"o"{tail}"#));
        assert!(login.validate(&claims, 1).is_err(), "{tail}");
        assert!(oid_bearer
            .verifier
            .validate(&claims, 1)
            .unwrap()
            .subject
            .ends_with(":o"));
        let id_tok = jwt(
            HEADER,
            &format!(
                r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","iat":1,"exp":1900000000,"nonce":"nonce-1","oid":"o"{tail}}}"#
            ),
            GOOD_SIG,
        );
        let host = Host::new();
        host.answer(200, &[], &token_answer(&id_tok));
        let bytes = complete_input(b"code=c&state=state-key", b"nonce-1", ISSUER);
        assert_eq!(
            run_login(&host, &oid_provider, auth::LOGIN_COMPLETE, &bytes)
                .unwrap_fail()
                .code(),
            refused::R_DENIED,
            "{tail}"
        );
    }
    let max_subject = "s".repeat(255);
    let projected_sub = login
        .validate(&with(&format!(r#","sub":"{max_subject}""#)), 1)
        .unwrap();
    assert!(projected_sub.subject.ends_with(&format!(":{max_subject}")));
    // Under the default `sub`-pinned verifier, `oid` does not override `sub`.
    let projected_default = login.validate(&with(r#","oid":"o","sub":"s""#), 1).unwrap();
    assert!(projected_default.subject.ends_with(":s"));
    // Under an `oid`-pinned provider, a valid `sub` plus nonblank `oid` resolves to `:o`,
    // while an ID token missing `oid` is declined instead of falling back to `sub`.
    let host = Host::new();
    let valid_oid_login = jwt(
        HEADER,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","iat":1,"exp":1900000000,"nonce":"nonce-1","oid":"o","sub":"s"}}"#
        ),
        GOOD_SIG,
    );
    host.answer(200, &[], &token_answer(&valid_oid_login));
    let bytes = complete_input(b"code=c&state=state-key", b"nonce-1", ISSUER);
    let reply = run_login(&host, &oid_provider, auth::LOGIN_COMPLETE, &bytes).unwrap();
    assert_eq!(
        texts(&reply, tag::ID_SUBJECT),
        ["oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:o"]
    );
    let host = Host::new();
    let missing_oid_login = jwt(
        HEADER,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","iat":1,"exp":1900000000,"nonce":"nonce-1","sub":"s"}}"#
        ),
        GOOD_SIG,
    );
    host.answer(200, &[], &token_answer(&missing_oid_login));
    let bytes = complete_input(b"code=c&state=state-key", b"nonce-1", ISSUER);
    assert_eq!(
        run_login(&host, &oid_provider, auth::LOGIN_COMPLETE, &bytes)
            .unwrap_fail()
            .code(),
        refused::R_DENIED
    );
}

#[test]
fn exp_and_nbf_are_judged_with_the_skew_and_fractions_round_conservatively() {
    let at = |tail: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"s"{tail}}}"#
        ))
    };
    let now = 1_800_000_000;
    assert_eq!(
        bearer().validate(&at(r#","exp":1799999000"#), now),
        Err(Rejection::Expired)
    );
    // Inside the 60 s skew an expired token still passes; past it, it does not.
    assert!(bearer().validate(&at(r#","exp":1799999950"#), now).is_ok());
    assert_eq!(
        bearer().validate(&at(r#","exp":1799999939"#), now),
        Err(Rejection::Expired)
    );
    // A fractional exp is floored: it never outlives its stated expiry.
    assert_eq!(
        bearer().validate(&at(r#","exp":1799999939.9"#), now),
        Err(Rejection::Expired)
    );
    assert!(matches!(
        bearer().validate(&at(""), now),
        Err(Rejection::Claims(_))
    ));
    assert!(matches!(
        bearer().validate(&at(r#","exp":"soon""#), now),
        Err(Rejection::Claims(_))
    ));
    // nbf: in the future beyond the skew is refused; unreadable is refused, never ignored; null is absent.
    assert!(matches!(
        bearer().validate(&at(r#","exp":1900000000,"nbf":1800000100"#), now),
        Err(Rejection::Claims(_))
    ));
    assert!(bearer()
        .validate(&at(r#","exp":1900000000,"nbf":1800000050"#), now)
        .is_ok());
    assert!(matches!(
        bearer().validate(&at(r#","exp":1900000000,"nbf":"later""#), now),
        Err(Rejection::Claims(_))
    ));
    assert!(bearer()
        .validate(&at(r#","exp":1900000000,"nbf":null"#), now)
        .is_ok());
}

#[test]
fn a_clock_below_the_floor_judges_no_token() {
    assert_eq!(clock_or_fail_closed(CLOCK_SANITY_FLOOR_UNIX - 1), i64::MAX);
    assert_eq!(
        clock_or_fail_closed(CLOCK_SANITY_FLOOR_UNIX),
        CLOCK_SANITY_FLOOR_UNIX
    );
    let mut host = Host::new();
    host.now = 5;
    let outcome = judge(&host, Some(&keys()), &bearer(), &good_token(""), host.now);
    let fail = outcome.expect_err("an outage, not a verdict");
    assert_eq!(fail.status(), Status::FAILED);
    assert_eq!(fail.code(), failed::F_UNAVAILABLE);
}

#[test]
fn the_identity_is_the_pinned_subject_claim_and_never_a_blank_or_mutable_claim() {
    let with = |tail: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","exp":1900000000{tail}}}"#
        ))
    };
    // Default issuer pins `sub`: `oid` is ignored, and a token lacking `sub` is rejected.
    let id = bearer()
        .validate(&with(r#","oid":"o-1","sub":"s-1""#), 1)
        .unwrap();
    assert!(id.subject.ends_with(":s-1"));
    assert!(bearer().validate(&with(r#","oid":"o-1""#), 1).is_err());
    assert!(bearer().validate(&with(r#","sub":"""#), 1).is_err());
    assert!(bearer()
        .validate(&with(r#","preferred_username":"ada""#), 1)
        .is_err());
    // An `oid`-pinned issuer reads only `oid` and never falls back to `sub`.
    let oid_oidc = plugin(r#","subject_claim":"oid""#);
    let id = oid_oidc
        .verifier
        .validate(&with(r#","oid":"o-1","sub":"s-1""#), 1)
        .unwrap();
    assert!(id.subject.ends_with(":o-1"));
    assert!(oid_oidc
        .verifier
        .validate(&with(r#","oid":"  ","sub":"s-1""#), 1)
        .is_err());
    assert!(oid_oidc
        .verifier
        .validate(&with(r#","sub":"s-1""#), 1)
        .is_err());
    let id = bearer()
        .validate(&with(r#","sub":"s","upn":"ada@x","email":"e@x""#), 1)
        .unwrap();
    assert_eq!(id.name.as_deref(), Some("ada@x"));
    // A blank display-name claim does not hide a usable later one.
    let id = bearer()
        .validate(
            &with(r#","sub":"s","name":" ","preferred_username":"ada""#),
            1,
        )
        .unwrap();
    assert_eq!(id.name.as_deref(), Some("ada"));
    let id = bearer()
        .validate(&with(r#","sub":"s","name":"""#), 1)
        .unwrap();
    assert_eq!(id.name, None);
}

#[test]
fn oid_and_sub_do_not_collide_in_one_principal_namespace() {
    let sub_only = jwt(
        HEADER,
        &format!(r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"shared-id","exp":1900000000}}"#),
        GOOD_SIG,
    );
    let oid_matches_sub = jwt(
        HEADER,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","oid":"shared-id","sub":"other-user","exp":1900000000}}"#
        ),
        GOOD_SIG,
    );

    // Default (`sub`-pinned): the two users resolve to distinct Busbar principals.
    let Verdict::Identity(a) = judged(&sub_only).unwrap() else {
        panic!("expected identity for sub-only token");
    };
    let Verdict::Identity(b) = judged(&oid_matches_sub).unwrap() else {
        panic!("expected identity for token with both oid and sub");
    };
    assert_eq!(
        a.subject,
        "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:shared-id"
    );
    assert_eq!(
        b.subject,
        "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:other-user"
    );
    assert_ne!(a.subject, b.subject);

    // `oid`-pinned: `oid` resolves to `:shared-id` and a token carrying only `sub` is rejected.
    let oid_oidc = plugin(r#","subject_claim":"oid""#);
    let Verdict::Identity(b_oid) = judge(
        &Host::new(),
        Some(&keys()),
        &oid_oidc.verifier,
        &oid_matches_sub,
        NOW,
    )
    .unwrap() else {
        panic!("expected identity for oid-carrying token");
    };
    assert_eq!(
        b_oid.subject,
        "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:shared-id"
    );
    assert_eq!(
        rejected_code(judge(
            &Host::new(),
            Some(&keys()),
            &oid_oidc.verifier,
            &sub_only,
            NOW,
        )),
        Deny::BadCredential
    );

    // Settings accept `"sub"`, `"oid"`, and `null` (dropped), preserve `"subject_claim"` in
    // canonical migration output, and refuse any other value.
    let settled = migrate::settle(
        format!(
            r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","subject_claim":"oid","jwks_min_refetch_secs":60}}"#
        )
        .as_bytes(),
    )
    .unwrap();
    let canonical = settled.canonical.expect("retired key triggers canonical");
    assert!(
        canonical.contains(r#""subject_claim":"oid""#),
        "{canonical}"
    );
    let again = migrate::settle(canonical.as_bytes()).unwrap();
    assert!(again.canonical.is_none() && again.notes.is_empty());

    let null_claim = migrate::settle(
        format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","subject_claim":null}}"#)
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(null_claim.notes.len(), 1);
    assert!(!null_claim
        .canonical
        .expect("null dropped")
        .contains("subject_claim"));

    for bad in [
        r#","subject_claim":"email""#,
        r#","subject_claim":"""#,
        r#","subject_claim":7"#,
    ] {
        let text = format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"{bad}}}"#);
        let fail = migrate::settle(text.as_bytes()).unwrap_err();
        assert_eq!(fail.code(), refused::R_CONFIG, "{bad}");
        assert!(
            fail.text().contains("subject_claim"),
            "{bad}: {}",
            fail.text()
        );
    }
}

#[test]
fn groups_come_from_the_role_claim_and_unreadable_values_are_flagged() {
    let with = |tail: &str| value(&claims(tail));
    let read = |verifier: &Verifier, tail: &str| verifier.validate(&with(tail), 1).unwrap();
    assert_eq!(read(&bearer(), r#","groups":["a","b"]"#).groups, ["a", "b"]);
    assert_eq!(read(&bearer(), r#","groups":"solo""#).groups, ["solo"]);
    let mixed = read(&bearer(), r#","groups":["a",1]"#);
    assert_eq!(mixed.groups, ["a"]);
    assert!(mixed.unreadable_groups);
    assert!(read(&bearer(), "").groups.is_empty());
    let roles = Verifier::new(ISSUER, AUDIENCE, "roles");
    assert_eq!(
        read(&roles, r#","roles":["admin"],"groups":["x"]"#).groups,
        ["admin"]
    );
}

#[test]
fn an_entra_groups_overage_is_refused_for_groups_and_not_for_roles() {
    let overage = r#","_claim_names":{"groups":"src1"},"_claim_sources":{"src1":{"endpoint":"x"}}"#;
    let with = value(&claims(overage));
    assert!(bearer().validate(&with, 1).is_err());
    assert!(Verifier::new(ISSUER, AUDIENCE, "roles")
        .validate(&with, 1)
        .is_ok());
}

#[test]
fn a_token_that_is_not_ours_is_not_mine() {
    for token in [
        "not-a-jwt".to_owned(),
        "a.b".to_owned(),
        "a.b.c.d".to_owned(),
        jwt(
            HEADER,
            r#"{"iss":"https://other.example.com","aud":"api://busbar"}"#,
            GOOD_SIG,
        ),
        jwt(HEADER, r#"{"aud":"api://busbar"}"#, GOOD_SIG),
        jwt(HEADER, "[1]", GOOD_SIG),
    ] {
        assert!(matches!(judged(&token), Ok(Verdict::NotMine(_))), "{token}");
    }
}

#[test]
fn an_oversized_bearer_jwt_is_ignored_as_not_mine() {
    const MAX_JWT_BYTES: usize = 65_536;
    let pad = "a".repeat(MAX_JWT_BYTES);
    let oversized = good_token(&format!(r#","pad":"{pad}""#));
    assert!(oversized.len() > MAX_JWT_BYTES);
    assert!(matches!(judged(&oversized), Ok(Verdict::NotMine(_))));
    assert!(crate::jwt::split_signed(&oversized).is_err());

    let fitted = good_token(&format!(r#","pad":"{}""#, "a".repeat(48_000)));
    assert!(fitted.len() <= MAX_JWT_BYTES);
    assert!(matches!(judged(&fitted), Ok(Verdict::Identity(_))));
}

#[test]
fn empty_crit_array_in_jose_header_is_rejected() {
    let empty_crit = jwt(
        r#"{"alg":"RS256","kid":"k1","crit":[]}"#,
        &claims(""),
        GOOD_SIG,
    );
    assert!(crate::jwt::split_signed(&empty_crit).is_err());
    assert_eq!(rejected_code(judged(&empty_crit)), Deny::BadCredential);

    let null_crit = jwt(
        r#"{"alg":"RS256","kid":"k1","crit":null}"#,
        &claims(""),
        GOOD_SIG,
    );
    let parts = crate::jwt::split_signed(&null_crit).expect("crit: null is accepted");
    assert!(!parts.header.crit);
}

#[test]
fn decode_wiped_rejects_base64url_padding() {
    assert_eq!(crate::jwt::decode_wiped("Zm8").unwrap().as_slice(), b"fo");
    assert_eq!(crate::jwt::decode_wiped("Zg").unwrap().as_slice(), b"f");
    for padded in ["Zm8=", "Zg==", "c2VjcmV0="] {
        assert!(
            crate::jwt::decode_wiped(padded).is_none(),
            "padded base64url {padded} must be rejected"
        );
    }
}

#[test]
fn a_bad_signature_a_wrong_alg_and_a_malformed_token_are_bad_credentials() {
    let forged = jwt(HEADER, &claims(""), b"forged");
    assert_eq!(rejected_code(judged(&forged)), Deny::BadCredential);
    for header in [
        r#"{"alg":"none","kid":"k1"}"#,
        r#"{"alg":"HS256","kid":"k1"}"#,
        r#"{"kid":"k1"}"#,
        r#"{"alg":"RS256","kid":"k1","crit":["exp"]}"#,
        r#"{"alg":"RS256","kid":7}"#,
        "[]",
    ] {
        let token = jwt(header, &claims(""), GOOD_SIG);
        assert_eq!(
            rejected_code(judged(&token)),
            Deny::BadCredential,
            "{header}"
        );
    }
    assert_eq!(
        rejected_code(judged(&format!(
            "{}.{}.@@@",
            b64(HEADER.as_bytes()),
            b64(claims("").as_bytes())
        ))),
        Deny::BadCredential
    );
}

#[test]
fn an_expired_token_is_refused_expired_and_a_wrong_claim_is_a_bad_credential() {
    let expired = jwt(
        HEADER,
        &claims("").replace("1900000000", "1700000000"),
        GOOD_SIG,
    );
    assert_eq!(rejected_code(judged(&expired)), Deny::Expired);
    let wrong_aud = jwt(
        HEADER,
        &claims("").replace(AUDIENCE, "api://elsewhere"),
        GOOD_SIG,
    );
    assert_eq!(rejected_code(judged(&wrong_aud)), Deny::BadCredential);
}

#[test]
fn an_unknown_key_id_and_no_key_set_at_all_are_both_keys_stale() {
    let unknown = jwt(r#"{"alg":"RS256","kid":"k9"}"#, &claims(""), GOOD_SIG);
    assert_eq!(judged(&unknown).unwrap(), Verdict::KeysStale);
    // LAND-OK: EXPECTED-VALUE no_key_set abi auth.rs KEYS_STALE: keys not held => KEYS_STALE, so the host refreshes
    let none = judge(&Host::new(), None, &bearer(), &good_token(""), NOW);
    assert_eq!(none.unwrap(), Verdict::KeysStale);
}

#[test]
fn an_unsupported_jose_header_is_rejected_before_key_selection() {
    let empty = JwkSet::default();
    for header in [
        r#"{"alg":"PS256","kid":"k1"}"#,
        r#"{"alg":"RS256","kid":"k1","crit":["example"],"example":true}"#,
    ] {
        let token = jwt(header, &claims(""), b"test-signature");
        for keys in [None, Some(&empty)] {
            let outcome = judge(&Host::new(), keys, &bearer(), &token, NOW).unwrap();
            assert!(
                matches!(
                    outcome,
                    Verdict::Rejected {
                        code: Deny::BadCredential,
                        ..
                    }
                ),
                "{header} returned {outcome:?}"
            );
        }
    }
}

#[test]
fn a_token_naming_no_kid_is_tried_only_against_the_one_key_that_can_sign_it() {
    let kidless = jwt(r#"{"alg":"RS256"}"#, &claims(""), GOOD_SIG);
    assert!(matches!(judged(&kidless), Ok(Verdict::Identity(_))));
    let two = parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"a","n":"$modulus","e":"AQAB"},{"kty":"RSA","kid":"b","n":"$modulus","e":"AQAB"}]}"#)
    .unwrap()
    .set;
    let outcome = judge(&Host::new(), Some(&two), &bearer(), &kidless, NOW);
    assert_eq!(outcome.unwrap(), Verdict::KeysStale);
}

#[test]
fn a_key_that_cannot_sign_never_verifies() {
    for key in [
        r#"{"kty":"RSA","kid":"k1","use":"enc","n":"$modulus","e":"AQAB"}"#,
        r#"{"kty":"RSA","kid":"k1","alg":"RS512","n":"$modulus","e":"AQAB"}"#,
        r#"{"kty":"RSA","kid":"k1","key_ops":["sign"],"n":"$modulus","e":"AQAB"}"#,
        r#"{"kty":"RSA","kid":"k1"}"#,
        r#"{"kty":"EC","kid":"k1","crv":"P-256","x":"AQAB","y":"AQAB"}"#,
    ] {
        let sibling = r#"{"kty":"RSA","kid":"other","n":"$modulus","e":"AQAB"}"#;
        let set = parse_fixture_keys(&format!(r#"{{"keys":[{key},{sibling}]}}"#))
            .unwrap()
            .set;
        let outcome = judge(&Host::new(), Some(&set), &bearer(), &good_token(""), NOW);
        assert_eq!(rejected_code(outcome), Deny::BadCredential, "{key}");
    }
}

#[test]
fn only_a_key_whose_use_is_sig_or_unstated_verifies() {
    let kidless = jwt(r#"{"alg":"RS256"}"#, &claims(""), GOOD_SIG);
    let set = |key_use: &str| {
        parse_fixture_keys(&format!(
            r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"{key_use}}}]}}"#
        ))
        .expect("test JWKS")
        .set
    };
    for key_use in ["", r#","use":null"#, r#","use":"sig""#] {
        let set = set(key_use);
        for token in [&good_token(""), &kidless] {
            let outcome = judge(&Host::new(), Some(&set), &bearer(), token, NOW);
            assert!(matches!(outcome, Ok(Verdict::Identity(_))), "{key_use}");
        }
    }
    // RFC 7517 §4.2: the values are case-sensitive, and only `sig` names signature use.
    for key_use in ["enc", "wrap", "SIG", ""] {
        let set = set(&format!(r#","use":"{key_use}""#));
        let named = judge(&Host::new(), Some(&set), &bearer(), &good_token(""), NOW);
        assert_eq!(rejected_code(named), Deny::BadCredential, "{key_use:?}");
        let lone = judge(&Host::new(), Some(&set), &bearer(), &kidless, NOW);
        assert_eq!(lone.unwrap(), Verdict::KeysStale, "{key_use:?}");
    }
}

#[test]
fn key_selection_distinguishes_an_absent_id_from_an_explicit_empty_id() {
    let one_usable = parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"usable","n":"$modulus","e":"AQAB"},{"kty":"RSA","kid":"malformed"}]}"#)
    .unwrap()
    .set;
    let two_usable = parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"","n":"$modulus","e":"AQAB"},{"kty":"RSA","kid":"other","n":"$modulus","e":"AQAB"}]}"#)
    .unwrap()
    .set;
    let selected_ids = [
        (&one_usable, None),
        (&two_usable, Some("")),
        (&two_usable, None),
        (&one_usable, Some("malformed")),
    ]
    .map(|(keys, kid)| {
        keys.select(kid, ALG_RS256)
            .map(|key| key.kid.as_deref())
            .collect::<Vec<_>>()
    });
    assert_eq!(
        selected_ids,
        [
            vec![Some("usable")],
            vec![Some("")],
            vec![],
            vec![Some("malformed")],
        ]
    );
}

#[test]
fn a_key_set_skips_entries_that_are_not_keys_and_refuses_one_that_is_nothing_but() {
    let parsed = parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"a","n":"$modulus","e":"AQAB"},"junk",{"kid":"nokty"},{"kty":"RSA","kid":5}]}"#)
    .unwrap();
    assert_eq!(parsed.set.keys.len(), 1);
    assert_eq!(parsed.malformed, 3);
    let mixed = parse_fixture_keys(
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"Aw"},{"kty":"RSA","kid":"broken"}]}"#,
    )
    .unwrap();
    assert_eq!(mixed.malformed, 1);
    assert_eq!(mixed.set.keys.len(), 2);
    assert!(JwkSet::parse(br#"{"keys":["junk"]}"#).is_err());
    assert!(JwkSet::parse(br#"{"nokeys":[]}"#).is_err());
    assert!(JwkSet::parse(b"[]").is_err());
    assert!(JwkSet::parse(b"not json").is_err());
}

#[test]
fn a_named_selection_keeps_all_equal_ids_in_document_order() {
    let parsed = parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"shared","use":"enc","n":"$modulus","e":"Aw"},{"kty":"RSA","kid":"other","n":"$modulus","e":"Aw"},{"kty":"RSA","kid":"shared","use":"sig","n":"$modulus","e":"Aw"}]}"#).unwrap();
    let uses: Vec<_> = parsed
        .set
        .select(Some("shared"), ALG_RS256)
        .map(|key| key.key_use.as_deref())
        .collect();
    assert_eq!(uses, [Some("enc"), Some("sig")]);
}

#[test]
fn a_key_set_rejects_an_array_of_malformed_supported_keys() {
    assert!(JwkSet::parse(MALFORMED_JWKS.as_bytes()).is_err());
}

#[test]
fn a_key_set_rejects_more_than_256_keys() {
    const MAX_JWKS_KEYS: usize = 256;
    let make_jwks = |count: usize| {
        let entries: Vec<String> = (0..count)
            .map(|i| format!(r#"{{"kty":"RSA","kid":"k{i}","n":"$modulus","e":"AQAB"}}"#))
            .collect();
        format!(r#"{{"keys":[{}]}}"#, entries.join(","))
    };
    let at_limit =
        parse_fixture_keys(&make_jwks(MAX_JWKS_KEYS)).expect("256 keys is within the limit");
    assert_eq!(at_limit.set.keys.len(), MAX_JWKS_KEYS);

    assert!(parse_fixture_keys(&make_jwks(MAX_JWKS_KEYS + 1)).is_err());
}

#[test]
fn rsa_keys_need_valid_public_integers() {
    let mut even_2048 = vec![0x80u8; 256];
    even_2048[255] = 0xfe;
    let even_2048_body = format!(
        r#"{{"keys":[{{"kty":"RSA","n":"{}","e":"AQAB"}}]}}"#,
        b64(&even_2048)
    );
    for body in [
        r#"{"keys":[{"kty":"RSA","n":"","e":"AQAB"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"AQAF","e":"Aw"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":""}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"AA"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"AQ"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"Ag"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"$modulus"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"AQAE","e":"Aw"}]}"#,
        even_2048_body.as_str(),
    ] {
        assert!(parse_fixture_keys(body).is_err());
    }
}

#[test]
fn a_key_set_rejects_duplicate_members_and_incomplete_octet_pair_keys() {
    for body in [
        r#"{"keys":[],"keys":[]}"#,
        r#"{"keys":[{"kty":"RSA","kty":"RSA","n":"$modulus","e":"Aw"}]}"#,
        r#"{"keys":[{"kty":"RSA","n":"$modulus","e":"Aw","key_ops":["verify","verify"]}]}"#,
        r#"{"keys":[{"kty":"oct"}]}"#,
    ] {
        assert!(parse_fixture_keys(body).is_err());
    }
    // Incomplete or malformed unsupported entries (missing RFC 8037 OKP parameters, wrong curve
    // length, padded base64url, duplicate members, incomplete AKP, or unknown kty) must not count
    // as well-formed unsupported rollovers and cannot authorize withdrawing active signing keys.
    for body in [
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519"}]}"#,
        r#"{"keys":[{"kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"Aw"}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo="}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":5,"x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        r#"{"keys":[{"kty":"AKP"}]}"#,
        r#"{"keys":[{"kty":"AKP","alg":"ML-DSA-44"}]}"#,
        r#"{"keys":[{"kty":"AKP","pub":"AQAB"}]}"#,
        r#"{"keys":[{"kty":"UNKNOWN","x":"AQAB"}]}"#,
    ] {
        assert!(parse_fixture_keys(body).is_err(), "{body}");
    }
}

#[test]
fn ec_keys_need_a_curve_name() {
    for body in [
        r#"{"keys":[{"kty":"EC","x":"AQAB","y":"AQAB"}]}"#,
        r#"{"keys":[{"kty":"EC","crv":null,"x":"AQAB","y":"AQAB"}]}"#,
        r#"{"keys":[{"kty":"EC","crv":"","x":"AQAB","y":"AQAB"}]}"#,
    ] {
        assert!(JwkSet::parse(body.as_bytes()).is_err());
    }
}

#[test]
fn public_key_sets_refuse_private_entries_even_with_a_usable_sibling() {
    for private in [
        r#"{"kty":"RSA","d":null}"#,
        r#"{"kty":"EC","d":null}"#,
        r#"{"kty":"OKP","d":null}"#,
        r#"{"kty":"oct","k":null}"#,
        r#"{"kty":"AKP","priv":null}"#,
    ] {
        let body = format!(r#"{{"keys":[{{"kty":"RSA","n":"$modulus","e":"Aw"}},{private}]}}"#);
        assert!(parse_fixture_keys(&body).is_err());
    }
}

#[test]
fn public_key_sets_refuse_private_entries_that_repeat_their_key_type() {
    for private in [
        r#"{"kty":"oct","k":"c2VjcmV0","kty":"RSA"}"#,
        r#"{"kty":"RSA","k":"c2VjcmV0","kty":"oct"}"#,
        r#"{"kty":"RSA","d":"AQAB","kty":"UNKNOWN"}"#,
        r#"{"kty":"UNKNOWN","d":"AQAB","kty":"RSA"}"#,
    ] {
        let body = format!(r#"{{"keys":[{{"kty":"RSA","n":"$modulus","e":"Aw"}},{private}]}}"#);
        assert_eq!(
            parse_fixture_keys(&body).err(),
            Some("the public key set contains private or symmetric key material"),
            "{private}"
        );
    }
}

#[test]
fn a_key_set_accepts_withdrawal_of_all_signing_keys() {
    for body in [
        r#"{"keys":[]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"other","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}]}"#,
        r#"{"keys":[{"kty":"RSA","kid":"enc","use":"enc","n":"AQAF","e":"AQAB"}]}"#,
    ] {
        let set = JwkSet::parse(body.as_bytes()).unwrap().set;
        assert!(set.select(None, ALG_RS256).next().is_none());
    }
}

#[test]
fn an_ec_key_needs_two_32_byte_coordinates() {
    let (x_bytes, y_bytes) = ([1u8; 32], [2u8; 32]);
    let (x, y) = (b64(&x_bytes), b64(&y_bytes));
    let ok = JwkSet::parse(
        format!(r#"{{"keys":[{{"kty":"EC","kid":"e","crv":"P-256","x":"{x}","y":"{y}"}}]}}"#)
            .as_bytes(),
    )
    .unwrap();
    let mut point = vec![0x04];
    point.extend_from_slice(&x_bytes);
    point.extend_from_slice(&y_bytes);
    assert_eq!(ok.set.keys[0].material, crate::jwks::Material::Ec { point });
    let outside = b64(&[0xff; 32]);
    for (a, b) in [(&outside, &y), (&x, &outside)] {
        let body = format!(r#"{{"keys":[{{"kty":"EC","crv":"P-256","x":"{a}","y":"{b}"}}]}}"#);
        assert!(JwkSet::parse(body.as_bytes()).is_err());
    }
    let short = parse_fixture_keys(r#"{"keys":[{"kty":"EC","kid":"e","crv":"P-256","x":"AQAB","y":"AQAB"},{"kty":"RSA","kid":"other","n":"$modulus","e":"AQAB"}]}"#)
    .unwrap();
    assert!(matches!(
        short.set.keys[0].material,
        crate::jwks::Material::Unusable(_)
    ));
}

#[test]
fn the_discovery_document_must_name_the_issuer_it_was_asked_for() {
    let cfg = settings("");
    let (found, notes) = parse_discovery(DISCOVERY.as_bytes(), &cfg).unwrap();
    assert!(notes.is_empty());
    assert_eq!(
        found.jwks_uri.as_deref(),
        Some("https://idp.example.com/keys")
    );
    assert_eq!(
        found.token_endpoint.as_deref(),
        Some("https://idp.example.com/token")
    );
    let mut other = settings("");
    other.issuer = "https://other.example.com".to_owned();
    assert!(parse_discovery(DISCOVERY.as_bytes(), &other).is_err());
    assert!(parse_discovery(br#"{"jwks_uri":"https://x/keys"}"#, &cfg).is_err());
    // A key-set URL that is not one makes the document unusable: verify depends on it.
    for bad in [
        r#"{"issuer":"https://idp.example.com","jwks_uri":7}"#,
        r#"{"issuer":"https://idp.example.com","jwks_uri":"not a url"}"#,
    ] {
        assert!(parse_discovery(bad.as_bytes(), &cfg).is_err(), "{bad}");
    }
    // A login member that is not a usable URL is left out with a note; the key-set URL still serves.
    for bad in [
        r#""token_endpoint":"ftp://x/t""#,
        r#""token_endpoint":"https://x/t#frag""#,
        r#""token_endpoint":7"#,
        r#""authorization_endpoint":"https://x/a#frag""#,
        r#""authorization_endpoint":"https://x/a ""#,
        r#""authorization_endpoint":"http://id.example/a""#,
    ] {
        let body = format!(
            r#"{{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys",{bad}}}"#
        );
        let (found, notes) = parse_discovery(body.as_bytes(), &cfg).expect(&body);
        assert_eq!(
            found.jwks_uri.as_deref(),
            Some("https://idp.example.com/keys"),
            "{body}"
        );
        assert!(
            found.authorization_endpoint.is_none() && found.token_endpoint.is_none(),
            "{body}"
        );
        assert_eq!(notes.len(), 1, "{body}");
        // The note names why, never the URL.
        assert!(!notes[0].contains("://"), "{body}: {}", notes[0]);
    }
    let (found, notes) = parse_discovery(
        br#"{"issuer":"https://idp.example.com","authorization_endpoint":"http://127.0.0.1/a"}"#,
        &cfg,
    )
    .unwrap();
    assert!(notes.is_empty());
    assert_eq!(
        found.authorization_endpoint.as_deref(),
        Some("http://127.0.0.1/a")
    );
    // A member that is absent is just absent.
    let (bare, notes) = parse_discovery(SPARSE_DISCOVERY.as_bytes(), &cfg).unwrap();
    assert!(bare.jwks_uri.is_none() && bare.token_endpoint.is_none() && notes.is_empty());
}

#[test]
fn overridden_discovery_fields_do_not_block_the_configured_endpoints() {
    let cfg = settings(WIRED);
    let body = br#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys","authorization_endpoint":5,"token_endpoint":false}"#;
    let (found, notes) = parse_discovery(body, &cfg).unwrap();
    // A member the settings configure is never read, so it raises no note however bad it is.
    assert!(notes.is_empty(), "{notes:?}");
    assert_eq!(
        found.jwks_uri.as_deref(),
        Some("https://idp.example.com/keys")
    );
    assert!(found.authorization_endpoint.is_none() && found.token_endpoint.is_none());
}

#[test]
fn the_retired_refetch_setting_and_nulls_are_dropped_and_the_canonical_form_is_a_fixed_point() {
    let old = format!(
        r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","jwks_min_refetch_secs":60,"client_id":null,"scopes":["profile"]}}"#
    );
    let settled = migrate::settle(old.as_bytes()).unwrap();
    assert_eq!(settled.notes.len(), 2);
    let canonical = settled.canonical.expect("converted");
    assert!(!canonical.contains("jwks_min_refetch_secs") && !canonical.contains("client_id"));
    let again = migrate::settle(canonical.as_bytes()).unwrap();
    assert!(again.canonical.is_none() && again.notes.is_empty());
    assert_eq!(again.config, settled.config);
}

#[test]
fn bound_references_survive_the_round_trip_and_literals_are_refused() {
    let bound = format!(
        r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","ca_cert_pem":{{"$trust":2}},"client_secret":{{"$secret":3}}}}"#
    );
    let cfg = migrate::settle(bound.as_bytes()).unwrap().config;
    assert_eq!(cfg.trust().0, 2);
    assert_eq!(cfg.secret(), Some(SecretHandle(3)));
    assert!(cfg.canonical().contains(r#""ca_cert_pem":{"$trust":2}"#));
    assert!(cfg.canonical().contains(r#""client_secret":{"$secret":3}"#));
    for literal in [
        r#","client_secret":"hunter2""#,
        r#","ca_cert_pem":"-----BEGIN CERTIFICATE-----""#,
        r#","client_secret":{"$secret":0}"#,
        r#","client_secret":{"$secret":1,"x":1}"#,
    ] {
        let text = format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"{literal}}}"#);
        let fail = migrate::settle(text.as_bytes()).unwrap_err();
        assert_eq!(fail.code(), refused::R_CONFIG, "{literal}");
        assert!(!fail.text().contains("hunter2"));
    }
}

#[test]
fn settings_in_no_known_shape_are_refused_naming_the_key() {
    for (tail, key) in [
        (r#","surprise":1"#, "surprise"),
        (r#","jwks_url":" ""#, "jwks_url"),
        (r#","jwks_url":"ftp://x/keys""#, "jwks_url"),
        (r#","token_endpoint":"nope""#, "token_endpoint"),
        (r#","token_endpoint":"https://x/t#f""#, "token_endpoint"),
        (
            r#","authorization_endpoint":"https://x/a ""#,
            "authorization_endpoint",
        ),
        (
            r#","authorization_endpoint":"https://x/a#f""#,
            "authorization_endpoint",
        ),
        (r#","jwks_ttl_secs":"soon""#, "jwks_ttl_secs"),
        (r#","scopes":["a"," "]"#, "scopes"),
        (r#","scopes":"a""#, "scopes"),
        (r#","role_claim":"""#, "role_claim"),
    ] {
        let text = format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"{tail}}}"#);
        let fail = migrate::settle(text.as_bytes()).unwrap_err();
        assert_eq!(fail.code(), refused::R_CONFIG, "{tail}");
        assert!(fail.text().contains(key), "{tail}: {}", fail.text());
    }
    for text in [
        r#"{"audience":"a"}"#,
        r#"{"issuer":"https://x"}"#,
        r#"{"issuer":" https://x","audience":"a"}"#,
        r#"{"issuer":"https://x?q=1","audience":"a"}"#,
        r#"{"issuer":"https://x#f","audience":"a"}"#,
        r#"{"issuer":"https://x","audience":" "}"#,
        r#"[1]"#,
        "null",
        "",
    ] {
        assert!(migrate::settle(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn config_read_rejects_token_endpoint_with_fragment() {
    let doc = value(&format!(
        r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","token_endpoint":"https://idp.example.com/token#frag"}}"#
    ));
    let fail = Config::read(&doc).unwrap_err();
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("token_endpoint"), "{}", fail.text());
    assert!(fail.text().contains("fragment"), "{}", fail.text());
}

#[test]
fn the_issuer_and_audience_must_fit_a_minimal_compact_jwt() {
    let prefix = "https://issuer.example/";
    let issuer = format!("{prefix}{}x", "é".repeat(24_498));
    let payload = format!(r#"{{"iss":"{issuer}","aud":"{AUDIENCE}","sub":"x","exp":9e9}}"#);
    let token = jwt(r#"{"alg":"ES256"}"#, &payload, &[0; 64]);
    assert_eq!(token.len(), crate::jwt::MAX_JWT_BYTES);
    let settings_json =
        |issuer: &str| format!(r#"{{"issuer":"{issuer}","audience":"{AUDIENCE}"}}"#);
    let config = migrate::settle(settings_json(&issuer).as_bytes())
        .unwrap()
        .config;
    assert_eq!(config.issuer, issuer);

    let oversized = format!("{issuer}a");
    let fail = migrate::settle(settings_json(&oversized).as_bytes()).unwrap_err();
    assert_eq!(fail.code(), refused::R_CONFIG);
    assert!(fail.text().contains("settings.issuer"));

    let escaped = settings_json(&issuer).replace(AUDIENCE, r#"api://busba\""#);
    assert_eq!(
        migrate::settle(escaped.as_bytes()).unwrap_err().code(),
        refused::R_CONFIG
    );
}

#[test]
fn discovery_matters_only_while_an_endpoint_is_unnamed() {
    assert!(settings("").needs_discovery());
    let all = r#","jwks_url":"https://x/k","authorization_endpoint":"https://x/a","token_endpoint":"https://x/t""#;
    assert!(!settings(all).needs_discovery());
    let mut nested = settings("");
    nested.issuer = "https://id.example/tenant//".to_owned();
    assert_eq!(
        nested.discovery_url(),
        "https://id.example/tenant//.well-known/openid-configuration"
    );
    assert_eq!(
        settings("").discovery_url(),
        "https://idp.example.com/.well-known/openid-configuration"
    );
}

fn rec(record: u16, body: &[u8]) -> (u16, &[u8]) {
    (record, body)
}

fn input(records: &[(u16, &[u8])]) -> Vec<u8> {
    let mut reply = busbar_plugin_sdk::records::Reply::new();
    for (record, body) in records {
        reply.put(*record, body).expect("room");
    }
    reply.as_bytes().to_vec()
}

fn begin_input(extra: &[(u16, &[u8])]) -> Vec<u8> {
    let mut all: Vec<(u16, &[u8])> = vec![
        rec(auth::tag::L_RETURN_TO, b"/console"),
        rec(auth::tag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        rec(auth::tag::L_STATE_KEY, b"state-key"),
        rec(auth::tag::L_NONCE, b"nonce-1"),
    ];
    all.extend_from_slice(extra);
    input(&all)
}

fn sealed(issuer: &str, verifier: &str) -> Vec<u8> {
    let mut state = u16::try_from(issuer.len())
        .expect("short issuer")
        .to_be_bytes()
        .to_vec();
    state.extend_from_slice(issuer.as_bytes());
    state.extend_from_slice(verifier.as_bytes());
    state
}

fn complete_with_state(query: &[u8], nonce: &[u8], state: &[u8]) -> Vec<u8> {
    input(&[
        rec(auth::tag::L_CALLBACK_QUERY, query),
        rec(auth::tag::L_STATE, state),
        rec(auth::tag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        rec(auth::tag::L_NONCE, nonce),
    ])
}

fn complete_input(query: &[u8], nonce: &[u8], issuer: &str) -> Vec<u8> {
    complete_with_state(query, nonce, &sealed(issuer, RFC_VERIFIER))
}

fn bodies(reply: &busbar_plugin_sdk::records::Reply, wanted: u16) -> Vec<Vec<u8>> {
    Records::new(reply.as_bytes())
        .filter_map(Result::ok)
        .filter(|r| r.tag == wanted)
        .map(|r| r.body.to_vec())
        .collect()
}

fn login_records(bytes: &[u8]) -> Vec<LoginRecord<'_>> {
    let mut out = Vec::new();
    for rec in Records::new(bytes) {
        let Ok(rec) = rec else {
            out.push(LoginRecord::Malformed);
            break;
        };
        let body = rec.body;
        out.push(match rec.tag {
            auth::tag::L_RETURN_TO => LoginRecord::ReturnTo(body),
            auth::tag::L_REDIRECT_URI => LoginRecord::RedirectUri(body),
            auth::tag::L_STATE_KEY => LoginRecord::StateKey(body),
            auth::tag::L_NONCE => LoginRecord::Nonce(body),
            auth::tag::L_CALLBACK_QUERY => LoginRecord::CallbackQuery(body),
            auth::tag::L_STATE => LoginRecord::State(body),
            auth::tag::L_USERNAME => LoginRecord::Username(body),
            auth::tag::L_PASSWORD => LoginRecord::Password(body),
            auth::tag::L_CONNECT => LoginRecord::Connect(body),
            auth::tag::L_SCOPE => LoginRecord::Scope(body),
            auth::tag::L_CHALLENGE => LoginRecord::Challenge(body),
            auth::tag::L_PRIOR_GRANT => LoginRecord::PriorGrant(body),
            _ => LoginRecord::Other,
        });
    }
    out
}

fn parse_step(step: u32, bytes: &[u8]) -> Result<login::Step, Fail> {
    let step = match step {
        auth::LOGIN_BEGIN => TypedStep::Begin,
        auth::LOGIN_COMPLETE => TypedStep::Complete,
        auth::LOGIN_CREDENTIAL => TypedStep::Credential,
        _ => return Err(Fail::unsupported()),
    };
    login::Step::from_records(step, login_records(bytes))
}

fn login_answer(outcome: login::Outcome) -> Reply {
    let mut reply = Reply::new();
    match outcome {
        login::Outcome::Redirect { url, state } => {
            reply.put_text(auth::tag::REDIRECT, &url).expect("room");
            reply.put(auth::tag::STATE, &state).expect("room");
        }
        login::Outcome::Admit(identity) => {
            reply
                .put_text(tag::ID_SUBJECT, &identity.subject)
                .expect("room");
            identity_records(&mut reply, &identity).expect("room");
        }
    }
    reply
}

impl crate::IdentitySink for Reply {
    fn group(&mut self, group: &str) -> Result<(), Full> {
        self.put_text(tag::ID_GROUP, group)
    }

    fn claim(&mut self, name: &str, value: &[u8]) -> Result<(), Full> {
        self.put_pair(tag::ID_CLAIM, name, value)
    }

    fn expires_at_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.put_fact(auth::F_EXPIRES_AT_S, epoch_s)
    }

    fn live_until_s(&mut self, epoch_s: u64) -> Result<(), Full> {
        self.put_fact(auth::VF_LIVE_UNTIL, epoch_s)
    }

    fn audience(&mut self, audience: &str) -> Result<(), Full> {
        self.put_fact_text(auth::VF_AUDIENCE, audience)
    }
}

fn identity_records(reply: &mut Reply, identity: &Identity) -> Result<(), Full> {
    crate::identity_answer(reply, identity)
}

fn verdict_answer(reply: &mut Reply, identity: &Identity) -> Result<(), Full> {
    reply.put_text(tag::ID_SUBJECT, &identity.subject)?;
    crate::verdict_answer(reply, identity)
}

fn run_login(host: &Host, p: &Provider, step: u32, bytes: &[u8]) -> Result<Reply, Fail> {
    let step = parse_step(step, bytes)?;
    block_on(login::login(host, p, step)).map(login_answer)
}

fn texts(reply: &busbar_plugin_sdk::records::Reply, wanted: u16) -> Vec<String> {
    Records::new(reply.as_bytes())
        .filter_map(Result::ok)
        .filter(|r| r.tag == wanted)
        .map(|r| String::from_utf8_lossy(r.body).into_owned())
        .collect()
}

const WIRED: &str = r#","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token""#;

#[test]
fn begin_answers_the_authorize_url_with_its_own_s256_challenge_core_s_state_and_nonce() {
    let p = provider(&format!(r#","scopes":["profile","openid"]{WIRED}"#));
    let host = Host::new();
    let reply = run_login(
        &host,
        &p,
        auth::LOGIN_BEGIN,
        &begin_input(&[rec(auth::tag::L_SCOPE, b"email profile")]),
    )
    .unwrap();
    let url = &texts(&reply, auth::tag::REDIRECT)[0];
    // The challenge is the plugin's own (RFC 7636 Appendix B's, from the scripted DRBG), never core's.
    assert_eq!(
        url,
        "https://idp.example.com/authorize?response_type=code&client_id=api%3A%2F%2Fbusbar\
         &redirect_uri=https%3A%2F%2Fbusbar.example%2Fcb&scope=openid%20profile%20email\
         &state=state-key&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM\
         &code_challenge_method=S256&nonce=nonce-1"
    );
    assert!(!url.contains("secret") && !url.contains(RFC_VERIFIER));
    // The challenge is the host's SHA-256 of exactly the verifier, which is 43 base64url characters.
    assert_eq!(host.digested(), [RFC_VERIFIER.as_bytes().to_vec()]);
    assert_eq!(RFC_VERIFIER.len(), login::VERIFIER_LEN);
    // STATE is the issuer asked and the verifier, length-prefixed, and never the nonce.
    let state = &bodies(&reply, auth::tag::STATE)[0];
    assert_eq!(state, &sealed(ISSUER, RFC_VERIFIER));
    assert_eq!(
        split_state(state),
        Some((ISSUER.as_bytes(), RFC_VERIFIER.as_bytes()))
    );
    assert!(!state.windows(b"nonce".len()).any(|w| w == b"nonce"));
    // No verifier reaches a log line.
    for line in host.logs() {
        assert!(!line.contains(RFC_VERIFIER), "{line}");
    }
}

#[test]
fn the_challenge_begin_sends_is_the_s256_of_the_verifier_complete_exchanges() {
    let p = provider(&format!(r#","client_id":"{BROWSER_CLIENT_ID}"{WIRED}"#));
    let host = Host::new();
    let begun = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap();
    let url = texts(&begun, auth::tag::REDIRECT).remove(0);
    let query = url.split_once('?').unwrap().1;
    assert_eq!(
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix("client_id=")),
        Some(BROWSER_CLIENT_ID)
    );
    let challenge = query
        .split('&')
        .find_map(|pair| pair.strip_prefix("code_challenge="))
        .expect("a code_challenge")
        .to_owned();
    let state = bodies(&begun, auth::tag::STATE).remove(0);
    let token = jwt(
        HEADER,
        &claims_for_audience(BROWSER_CLIENT_ID, r#","nonce":"nonce-1","iat":1800000000"#),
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
    let body = String::from_utf8(host.sent()[0].body.clone()).unwrap();
    assert_eq!(
        body.split('&')
            .find_map(|pair| pair.strip_prefix("client_id=")),
        Some(BROWSER_CLIENT_ID)
    );
    let sent = body
        .split('&')
        .find_map(|pair| pair.strip_prefix("code_verifier="))
        .expect("a code_verifier");
    // The verifier COMPLETE sends is the one BEGIN sealed into STATE.
    assert_eq!(
        split_state(&state).map(|(_, verifier)| verifier),
        Some(sent.as_bytes())
    );
    assert_eq!(sent, RFC_VERIFIER);
    // S256: base64url-no-pad(SHA-256(verifier)), RFC 7636 §4.2 (the Appendix B pair).
    let digest = host.digest(Hash::Sha256, sent.as_bytes()).unwrap();
    assert_eq!(challenge, b64(digest.as_slice()));
    assert_eq!(challenge, RFC_CHALLENGE);
}

#[test]
fn begin_is_failed_when_the_host_cannot_draw_or_hash_the_verifier() {
    let p = provider(WIRED);
    let mut host = Host::new();
    host.rng = None;
    let fail = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
    // No fallback: the digest is never asked for a verifier that was not drawn.
    assert!(host.digested().is_empty());
    let mut host = Host::new();
    host.digest_fails = true;
    let fail = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

#[test]
fn begin_replaces_generated_parameters_and_retains_other_endpoint_parameters() {
    let url = authorize_url(
        "https:x/a?tenant=t%2bx+y&state=old&%73tate=stale&client%5fid=old&nonce&flag&tenant=other",
        "c",
        "openid",
        "https://r",
        "s",
        "ch",
        "n",
    )
    .unwrap();
    assert_eq!(
        url,
        "https://x/a?tenant=t%2bx+y&flag&tenant=other&response_type=code&client_id=c\
         &redirect_uri=https%3A%2F%2Fr&scope=openid&state=s&code_challenge=ch&code_challenge_method=S256&nonce=n"
    );
    assert_eq!(scope_value(&[], &[" ", "a", "a"]), "openid a");
}

#[test]
fn begin_refuses_what_it_cannot_serve() {
    let p = provider(WIRED);
    let host = Host::new();
    // No nonce could never bind the id_token; a missing input is an invalid login.
    let no_nonce = input(&[
        rec(auth::tag::L_REDIRECT_URI, b"https://r"),
        rec(auth::tag::L_STATE_KEY, b"s"),
    ]);
    assert_eq!(
        run_login(&host, &p, auth::LOGIN_BEGIN, &no_nonce)
            .unwrap_fail()
            .code(),
        refused::R_INVALID
    );
    // A caller connection and a username-and-password login are not a redirect login of this plugin.
    let connect = begin_input(&[rec(auth::tag::L_CONNECT, b"upstream")]);
    assert_eq!(
        run_login(&host, &p, auth::LOGIN_BEGIN, &connect)
            .unwrap_fail()
            .code(),
        refused::R_UNSUPPORTED
    );
    assert_eq!(
        parse_step(auth::LOGIN_CREDENTIAL, &begin_input(&[]))
            .err()
            .map(|f| f.code()),
        Some(refused::R_UNSUPPORTED)
    );
    // Nothing configured and nothing discovered: the login is declined, not an outage.
    let bare = provider("");
    host.answer(
        200,
        &[],
        r#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys"}"#,
    );
    block_on(bare.warm_discovery(&host)).unwrap();
    let declined = run_login(&host, &bare, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap_fail();
    assert_eq!(
        (declined.status(), declined.code()),
        (Status::REFUSED, refused::R_DENIED)
    );
}

#[test]
fn challenge_and_prior_grant_are_refused_as_caller_connections_not_ignored() {
    let p = provider(WIRED);
    let refused_connection = |fail: Fail, what: &str| {
        assert_eq!(
            (fail.status(), fail.code(), fail.text()),
            (
                Status::REFUSED,
                refused::R_UNSUPPORTED,
                "this plugin serves user logins only, not caller connections"
            ),
            "{what}"
        );
    };
    for (record, body) in [
        (auth::tag::L_CHALLENGE, &b"Bearer scope=\"upstream\""[..]),
        (auth::tag::L_CHALLENGE, &b"\xff"[..]),
        (auth::tag::L_PRIOR_GRANT, &b"\x00\xffopaque-grant"[..]),
        (auth::tag::L_PRIOR_GRANT, &b""[..]),
    ] {
        let what = format!("record {record} body {body:?}");
        let begin = begin_input(&[rec(record, body)]);
        let Ok(login::Step::Begin(parsed)) = parse_step(auth::LOGIN_BEGIN, &begin) else {
            panic!("{what}: a BEGIN");
        };
        assert!(parsed.connect, "{what}: a caller connection");
        let host = Host::new();
        refused_connection(
            run_login(&host, &p, auth::LOGIN_BEGIN, &begin).unwrap_fail(),
            &format!("BEGIN {what}"),
        );
        assert!(host.sent().is_empty(), "BEGIN {what}: nothing sent");

        let mut complete = complete_input(b"code=1&state=state-key", b"nonce-1", ISSUER);
        complete.extend_from_slice(&input(&[rec(record, body)]));
        let host = Host::new();
        refused_connection(
            run_login(&host, &p, auth::LOGIN_COMPLETE, &complete).unwrap_fail(),
            &format!("COMPLETE {what}"),
        );
        assert!(host.sent().is_empty(), "COMPLETE {what}: nothing sent");

        let fail = parse_step(auth::LOGIN_CREDENTIAL, &begin)
            .err()
            .unwrap_or_else(|| panic!("{what}: CREDENTIAL refused"));
        assert_eq!(
            (fail.code(), fail.text()),
            (
                refused::R_UNSUPPORTED,
                "this plugin serves redirect logins only"
            ),
            "CREDENTIAL {what}"
        );
    }
    // Without them a browser login still answers its redirect.
    assert!(run_login(&Host::new(), &p, auth::LOGIN_BEGIN, &begin_input(&[])).is_ok());
}

#[test]
fn login_input_refuses_malformed_records_and_non_text_as_the_legacy_walk_did() {
    let refused_invalid = |step: u32, bytes: &[u8], what: &str| {
        let fail = parse_step(step, bytes)
            .err()
            .unwrap_or_else(|| panic!("{what}: refused"));
        assert_eq!(
            (fail.status(), fail.code(), fail.text()),
            (Status::REFUSED, refused::R_INVALID, ""),
            "{what}"
        );
    };
    let steps = [
        auth::LOGIN_BEGIN,
        auth::LOGIN_COMPLETE,
        auth::LOGIN_CREDENTIAL,
    ];
    // A request whose framing breaks after well-formed records.
    let mut truncated = begin_input(&[]);
    truncated.extend_from_slice(&[1, 0, 0]);
    for step in steps {
        refused_invalid(step, &truncated, "a truncated record");
    }
    // Each text record that is not UTF-8, in either step and before a username-and-password step is declined.
    for record in [
        auth::tag::L_REDIRECT_URI,
        auth::tag::L_STATE_KEY,
        auth::tag::L_NONCE,
        auth::tag::L_SCOPE,
        auth::tag::L_CALLBACK_QUERY,
    ] {
        let bytes = begin_input(&[rec(record, b"\xff")]);
        for step in steps {
            refused_invalid(step, &bytes, &format!("record {record} in step {step}"));
        }
    }
    // A step core does not define is the SDK adapter's refusal, before any record is read.
    assert_eq!(
        parse_step(0xdead, &truncated).err().map(|f| f.code()),
        Some(refused::R_UNSUPPORTED)
    );

    // Raw L_STATE, a non-text L_CONNECT body and the unread records are taken as they come; the last of a
    // duplicated record wins.
    let unread = [
        rec(auth::tag::L_RETURN_TO, b"\xff"),
        rec(auth::tag::L_USERNAME, b"\xff"),
        rec(auth::tag::L_PASSWORD, b"\xff"),
        rec(0x7fff, b"\xff"),
        rec(auth::tag::L_NONCE, b"nonce-2"),
        rec(auth::tag::L_SCOPE, b"a"),
        rec(auth::tag::L_SCOPE, b"b"),
    ];
    let Ok(login::Step::Begin(begin)) = parse_step(auth::LOGIN_BEGIN, &begin_input(&unread)) else {
        panic!("a BEGIN");
    };
    assert!(!begin.connect);
    assert_eq!(begin.nonce.as_deref(), Some("nonce-2"));
    assert_eq!(begin.scope.as_deref(), Some("b"));
    assert_eq!(begin.state_key.as_deref(), Some("state-key"));
    assert_eq!(
        begin.redirect_uri.as_deref(),
        Some("https://busbar.example/cb")
    );
    let connect = begin_input(&[rec(auth::tag::L_CONNECT, b"\xff")]);
    let Ok(login::Step::Begin(begin)) = parse_step(auth::LOGIN_BEGIN, &connect) else {
        panic!("a BEGIN");
    };
    assert!(begin.connect);

    let complete = input(&[
        rec(auth::tag::L_STATE, b"\xff\x00first"),
        rec(auth::tag::L_CALLBACK_QUERY, b"code=1"),
        rec(auth::tag::L_STATE, b"\xfe\x00last"),
        rec(auth::tag::L_CALLBACK_QUERY, b"code=2"),
        rec(auth::tag::L_CONNECT, b"\xff"),
        rec(auth::tag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        rec(auth::tag::L_NONCE, b"nonce-1"),
        rec(auth::tag::L_NONCE, b"nonce-2"),
    ]);
    let Ok(login::Step::Complete(complete)) = parse_step(auth::LOGIN_COMPLETE, &complete) else {
        panic!("a COMPLETE");
    };
    assert!(complete.connect);
    assert_eq!(
        complete.state.as_ref().map(SecureVec::as_slice),
        Some(&b"\xfe\x00last"[..])
    );
    assert_eq!(
        complete.callback_query.as_ref().map(SecureVec::as_slice),
        Some(&b"code=2"[..])
    );
    assert_eq!(complete.nonce.as_deref(), Some("nonce-2"));
    assert_eq!(
        complete.redirect_uri.as_deref(),
        Some("https://busbar.example/cb")
    );
}

#[test]
fn begin_stops_before_redirect_when_discovery_has_no_token_endpoint() {
    let p = provider("");
    let host = Host::new();
    host.answer(200, &[], UPDATED_DISCOVERY);
    block_on(p.warm_discovery(&host)).unwrap();
    let error = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap_fail();
    assert_eq!(
        (error.status(), error.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

#[test]
fn begin_uses_the_authorize_endpoint_discovered_at_open() {
    let p = provider("");
    let host = Host::new();
    host.answer(200, &[], DISCOVERY);
    block_on(p.warm_discovery(&host)).unwrap();
    for _ in 0..2 {
        let reply = run_login(&host, &p, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap();
        assert!(
            texts(&reply, auth::tag::REDIRECT)[0].starts_with("https://idp.example.com/authorize?")
        );
    }
    let sent = host.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].url,
        "https://idp.example.com/.well-known/openid-configuration"
    );
    assert_eq!(sent[0].egress, egress::OPERATOR_INFRASTRUCTURE);
}

fn id_token(extra: &str, signature: &[u8]) -> String {
    jwt(
        HEADER,
        &claims(&format!(r#","iat":1800000000,"nonce":"nonce-1"{extra}"#)),
        signature,
    )
}

fn token_answer(id_token: &str) -> String {
    format!(
        r#"{{"access_token":"at","refresh_token":"rt","id_token":"{id_token}","token_type":"Bearer"}}"#
    )
}

#[test]
fn complete_exchanges_the_code_and_answers_the_verified_identity() {
    let p = provider(&format!(
        r#","ca_cert_pem":{{"$trust":4}},"client_secret":{{"$secret":5}}{WIRED}"#
    ));
    let mut host = Host::new();
    host.secret = Some(b"s3cret & more".to_vec());
    host.answer(
        200,
        &[],
        &token_answer(&id_token(r#","groups":["g1",7],"name":"Ada""#, GOOD_SIG)),
    );
    let bytes = complete_input(b"code=abc%20123&state=state-key", b"nonce-1", ISSUER);
    let reply = run_login(&host, &p, auth::LOGIN_COMPLETE, &bytes).unwrap();
    assert_eq!(
        texts(&reply, tag::ID_SUBJECT),
        ["oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1"]
    );
    assert_eq!(texts(&reply, tag::ID_GROUP), ["g1"]);
    assert!(host
        .logs()
        .iter()
        .any(|msg| msg == crate::claims::UNREADABLE_GROUPS));
    let sent = host.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        (sent[0].method.as_str(), sent[0].url.as_str()),
        ("POST", "https://idp.example.com/token")
    );
    assert_eq!(
        (sent[0].egress, sent[0].trust),
        (egress::OPERATOR_INFRASTRUCTURE, 4)
    );
    let body = String::from_utf8(sent[0].body.clone()).unwrap();
    assert_eq!(
        body,
        "grant_type=authorization_code&code=abc%20123&redirect_uri=https%3A%2F%2Fbusbar.example%2Fcb\
         &code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk\
         &client_id=api%3A%2F%2Fbusbar&client_secret=s3cret%20%26%20more"
    );
    // No secret, code or verifier reaches a log line.
    for line in host.logs() {
        assert!(
            !line.contains("s3cret") && !line.contains("abc") && !line.contains(RFC_VERIFIER),
            "{line}"
        );
    }
}

#[test]
fn complete_ignores_empty_error_param_when_code_is_present() {
    let p = provider(WIRED);
    let host = Host::new();
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    let bytes = complete_input(b"code=abc&error=", b"nonce-1", ISSUER);
    let reply = run_login(&host, &p, auth::LOGIN_COMPLETE, &bytes).unwrap();
    assert_eq!(
        texts(&reply, tag::ID_SUBJECT),
        ["oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1"]
    );
    assert_eq!(host.sent().len(), 1);
}

#[test]
fn complete_sends_no_secret_when_core_bound_none() {
    let p = provider(WIRED);
    let host = Host::new();
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    run_login(
        &host,
        &p,
        auth::LOGIN_COMPLETE,
        &complete_input(b"code=c", b"nonce-1", ISSUER),
    )
    .unwrap();
    let body = String::from_utf8(host.sent()[0].body.clone()).unwrap();
    assert!(!body.contains("client_secret"));
}

#[test]
fn complete_refuses_a_failed_state_or_nonce_check_as_security_check() {
    let p = provider(WIRED);
    let host = Host::new();
    let code = |fail: Fail| (fail.status(), fail.code());
    // A login begun for another issuer, its STATE otherwise well formed.
    let other = complete_input(b"code=c", b"nonce-1", "https://other.example.com");
    assert_eq!(
        code(run_login(&host, &p, auth::LOGIN_COMPLETE, &other).unwrap_fail()),
        (Status::REFUSED, auth::SECURITY_CHECK)
    );
    // No nonce.
    let state = sealed(ISSUER, RFC_VERIFIER);
    let none = input(&[
        rec(auth::tag::L_CALLBACK_QUERY, b"code=c"),
        rec(auth::tag::L_STATE, &state),
        rec(auth::tag::L_REDIRECT_URI, b"https://r"),
    ]);
    assert_eq!(
        code(run_login(&host, &p, auth::LOGIN_COMPLETE, &none).unwrap_fail()),
        (Status::REFUSED, auth::SECURITY_CHECK)
    );
    // An id_token bound to another nonce.
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    let stale = complete_input(b"code=c", b"nonce-2", ISSUER);
    assert_eq!(
        code(run_login(&host, &p, auth::LOGIN_COMPLETE, &stale).unwrap_fail()),
        (Status::REFUSED, auth::SECURITY_CHECK)
    );
    assert_eq!(nonce_binds(&id_token("", GOOD_SIG), "nonce-1"), Some(true));
    for nonce in ["nonce-2", ""] {
        assert_eq!(nonce_binds(&id_token("", GOOD_SIG), nonce), Some(false));
    }
    assert_eq!(nonce_binds("not-a-jwt", "nonce-1"), None);
    assert_eq!(
        nonce_binds(&jwt(HEADER, &claims(""), GOOD_SIG), "nonce-1"),
        Some(false)
    );
}

#[test]
fn a_token_endpoint_republished_while_the_secret_is_pending_receives_the_exchange() {
    let p = provider(r#","client_secret":{"$secret":5},"jwks_url":"https://idp.example.com/keys""#);
    let metadata = Host::new();
    metadata.answer(200, &[], DISCOVERY);
    block_on(p.warm_discovery(&metadata)).unwrap();
    let host = Host {
        pause_secret: true,
        secret: Some(b"example".to_vec()),
        ..Host::new()
    };
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    let bytes = complete_input(b"code=c", b"nonce-1", ISSUER);
    let step = parse_step(auth::LOGIN_COMPLETE, &bytes).unwrap();
    let mut login = std::pin::pin!(login::login(&host, &p, step));
    assert!(login
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    let changed = DISCOVERY.replace("/token", "/new-token");
    metadata.answer(200, &[], JWKS).answer(200, &[], &changed);
    block_on(p.refresh(&metadata)).unwrap();
    block_on(login).unwrap();
    assert_eq!(host.sent()[0].url, "https://idp.example.com/new-token");
}

#[test]
fn complete_refuses_an_id_token_without_the_configured_issuer() {
    let p = provider(WIRED);
    let host = Host::new();
    let bytes = complete_input(b"code=c", b"nonce-1", ISSUER);
    for payload in [
        claims(r#","iat":1800000000,"nonce":"nonce-1""#)
            .replace(ISSUER, "https://other.example.com"),
        String::from(r#"{"nonce":"nonce-1","iat":1800000000}"#),
    ] {
        host.answer(200, &[], &token_answer(&jwt(HEADER, &payload, GOOD_SIG)));
        let fail = run_login(&host, &p, auth::LOGIN_COMPLETE, &bytes).unwrap_fail();
        assert_eq!(
            fail.text(),
            "the id_token does not name the configured issuer"
        );
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, auth::SECURITY_CHECK)
        );
    }
}

#[test]
fn complete_refuses_a_state_without_a_verifier_as_security_check_even_beside_core_s_verifier() {
    let p = provider(WIRED);
    let host = Host::new();
    let code = |fail: Fail| (fail.status(), fail.code());
    let long = format!("{RFC_VERIFIER}A");
    let bad = "dBjftJeZ4CVP+mB92K27uhbUJU1p1r/wW1gFWFOEjXk";
    let mut past_the_end = sealed(ISSUER, RFC_VERIFIER);
    let (prefix, rest) = past_the_end.split_at_mut(2);
    let issuer_len = u16::try_from(rest.len() + 1).expect("short test state");
    prefix.copy_from_slice(&issuer_len.to_be_bytes());
    let states: [(&str, Vec<u8>); 7] = [
        ("issuer only", ISSUER.as_bytes().to_vec()),
        ("layout without a verifier", sealed(ISSUER, "")),
        ("verifier cut short", sealed(ISSUER, &RFC_VERIFIER[..42])),
        ("verifier too long", sealed(ISSUER, &long)),
        ("verifier not base64url", sealed(ISSUER, bad)),
        ("length prefix past the end", past_the_end),
        ("empty", Vec::new()),
    ];
    for (what, state) in &states {
        let bytes = complete_with_state(b"code=c", b"nonce-1", state);
        assert_eq!(
            code(run_login(&host, &p, auth::LOGIN_COMPLETE, &bytes).unwrap_fail()),
            (Status::REFUSED, auth::SECURITY_CHECK),
            "{what}"
        );
        assert_eq!(split_state(state), None, "{what}");
    }
    // No STATE at all.
    let stateless = input(&[
        rec(auth::tag::L_CALLBACK_QUERY, b"code=c"),
        rec(auth::tag::L_REDIRECT_URI, b"https://busbar.example/cb"),
        rec(auth::tag::L_NONCE, b"nonce-1"),
    ]);
    assert_eq!(
        code(run_login(&host, &p, auth::LOGIN_COMPLETE, &stateless).unwrap_fail()),
        (Status::REFUSED, auth::SECURITY_CHECK)
    );
    // None of them reached the token endpoint.
    assert!(host.sent().is_empty());
}

#[test]
fn complete_declines_a_login_the_provider_refused_and_an_id_token_that_does_not_verify() {
    let p = provider(WIRED);
    let host = Host::new();
    let go = |query: &[u8]| {
        run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(query, b"nonce-1", ISSUER),
        )
    };
    // The provider sent the user back with an error, or the callback has no code: no token call is made.
    assert_eq!(
        go(b"error=access_denied").unwrap_fail().code(),
        refused::R_DENIED
    );
    assert_eq!(go(b"state=x").unwrap_fail().code(), refused::R_INVALID);
    assert_eq!(go(b"code=").unwrap_fail().code(), refused::R_INVALID);
    assert!(host.sent().is_empty());
    // invalid_grant (and invalid_client) at the token endpoint decline the login, they are not an outage.
    for body in [
        r#"{"error":"invalid_grant"}"#,
        r#"{"error":"invalid_client"}"#,
    ] {
        host.answer(400, &[], body);
        let fail = go(b"code=c").unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_DENIED),
            "{body}"
        );
    }
    // An id_token signed by no key of the provider is declined.
    host.answer(200, &[], &token_answer(&id_token("", b"forged")));
    assert_eq!(go(b"code=c").unwrap_fail().code(), refused::R_DENIED);
    // One for another audience, too.
    let wrong = jwt(
        HEADER,
        &claims_for_audience("api://elsewhere", r#","iat":1800000000,"nonce":"nonce-1""#),
        GOOD_SIG,
    );
    host.answer(200, &[], &token_answer(&wrong));
    assert_eq!(go(b"code=c").unwrap_fail().code(), refused::R_DENIED);
}

#[test]
fn complete_classifies_callback_errors_without_exchanging_a_code() {
    let p = provider(WIRED);
    for (error, status, code) in [
        ("server_error", Status::FAILED, failed::F_UPSTREAM),
        (
            "temporarily_unavailable",
            Status::FAILED,
            failed::F_UPSTREAM,
        ),
        ("access_denied", Status::REFUSED, refused::R_DENIED),
        ("application_error", Status::REFUSED, refused::R_DENIED),
    ] {
        let host = Host::new();
        let query = format!("error={error}");
        let fail = run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(query.as_bytes(), b"nonce-1", ISSUER),
        )
        .unwrap_fail();
        assert_eq!((fail.status(), fail.code()), (status, code), "{error}");
        assert!(!fail.text().contains(error), "{error}");
        assert!(host.sent().is_empty(), "{error}");
        assert_eq!(
            host.logs().iter().any(|line| line.contains(error)),
            error != "application_error",
            "{error}"
        );
    }
}

#[test]
fn complete_refuses_repeated_or_undecodable_callback_parameters_without_an_exchange() {
    let p = provider(WIRED);
    for query in [
        "error=&error=access_denied&code=abc",
        "code=abc&error=access_denied&error=",
        "code=first&code=second",
        "code=abc&c%6Fde=abc",
        "code=abc&code=%FF",
        "code=abc&error=%FF",
    ] {
        let host = Host::new();
        host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
        let fail = run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(query.as_bytes(), b"nonce-1", ISSUER),
        )
        .unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_INVALID),
            "{query}"
        );
        assert!(host.sent().is_empty(), "{query}");
    }
}

#[test]
fn delay_seconds_do_not_need_a_readable_host_clock() {
    assert_eq!(retry_after_at(b"15", None), Some(15));
    assert_eq!(retry_after_at(b" \t15\t", None), Some(15));
    assert_eq!(retry_after_at("\u{a0}15".as_bytes(), None), None);
    assert_eq!(retry_after_at(b"Fri, 01 Jan 2027 00:00:00 GMT", None), None);
}

#[test]
fn retry_after_accepts_http_dates_and_rejects_malformed_dates() {
    // 1994-11-06 08:49:37 UTC.
    let date_s = 784_111_777;
    for date in [
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
    ] {
        assert_eq!(
            retry_after_at(date.as_bytes(), Some(date_s - 90)),
            Some(90),
            "{date}"
        );
        assert_eq!(
            retry_after_at(date.as_bytes(), Some(date_s + 5)),
            Some(0),
            "{date}"
        );
    }
    for date in [
        "Thu, 31 Nov 1994 08:49:37 GMT",
        "Mon, 29 Feb 2021 08:49:37 GMT",
        "Sun, 06 Nov 1994 08:49:37 GMT trailing",
    ] {
        assert_eq!(
            retry_after_at(date.as_bytes(), Some(date_s)),
            None,
            "{date}"
        );
    }
}

#[test]
fn retry_after_rejects_a_missing_rfc850_separator() {
    assert_eq!(
        retry_after_at(b"Sunday, 06-Nov-94_08:49:37 GMT", Some(784_111_777)),
        None
    );
}

#[test]
fn retry_after_places_an_rfc850_year_using_the_callers_clock() {
    let start_of_2026 = 1_767_225_600;
    let start_of_2076 = 3_345_062_400;
    // One second before the 50-year boundary, "76" must refer to 1976.
    assert_eq!(
        retry_after_at(b"Thursday, 01-Jan-76 00:00:00 GMT", Some(start_of_2026 - 1)),
        Some(0)
    );
    // At exactly 50 years ahead, "76" refers to 2076.
    assert_eq!(
        retry_after_at(b"Wednesday, 01-Jan-76 00:00:00 GMT", Some(start_of_2026)),
        Some(start_of_2076 - start_of_2026)
    );
}

#[test]
fn retry_after_accepts_a_leap_second() {
    assert_eq!(
        retry_after_at(b"Sat, 31 Dec 2016 23:59:60 GMT", Some(1_483_228_799)),
        Some(1)
    );
}

#[test]
fn retry_after_clamps_valid_pre_epoch_dates_to_zero() {
    assert_eq!(
        retry_after_at(b"Wed, 31 Dec 1969 23:59:59 GMT", Some(0)),
        Some(0)
    );
}

#[test]
fn complete_reports_a_provider_outage_as_failed_with_its_retry_after() {
    let p = provider(WIRED);
    let host = Host::new();
    let go = || {
        run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(b"code=c", b"nonce-1", ISSUER),
        )
    };
    let facts = |fail: &Fail| fail.facts().collect::<Vec<_>>();
    host.answer(503, &[("retry-after", "120")], "busy");
    let fail = go().unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );
    assert!(facts(&fail).contains(&(fact::FACT_RETRY_AFTER_S, 120)));
    assert!(facts(&fail).contains(&(fact::FACT_BACKEND_STATUS, 503)));
    // An error status with no recognised OAuth error is the provider not serving too.
    host.answer(403, &[], "<html>blocked</html>");
    let fail = go().unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UPSTREAM)
    );
    assert!(facts(&fail)
        .iter()
        .all(|(k, _)| *k != fact::FACT_RETRY_AFTER_S));
    // Not reached at all.
    host.unreachable(NeedErr::Unavailable);
    assert_eq!(go().unwrap_fail().code(), failed::F_UNAVAILABLE);
    host.unreachable(NeedErr::Timeout);
    assert_eq!(go().unwrap_fail().code(), failed::F_TIMEOUT);
    // A 200 that is not a token answer.
    for body in [
        "not json",
        "[1]",
        r#"{"access_token":"at"}"#,
        r#"{"id_token":null}"#,
        r#"{"id_token":7}"#,
        r#"{"id_token":"unreadable"}"#,
    ] {
        host.answer(200, &[("retry-after", "25")], body);
        let fail = go().unwrap_fail();
        assert!(facts(&fail).contains(&(fact::FACT_RETRY_AFTER_S, 25)));
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_PROTOCOL),
            "{body}"
        );
    }
}

#[test]
fn a_destination_the_guard_refuses_is_raised_once_as_the_declared_diagnostic() {
    let p = provider(WIRED);
    let host = Host::new();
    let go = || {
        run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(b"code=c", b"nonce-1", ISSUER),
        )
    };
    host.unreachable(NeedErr::Denied);
    host.unreachable(NeedErr::Denied);
    for _ in 0..2 {
        let fail = go().unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code(), fail.error()),
            (
                Status::REFUSED,
                refused::R_DENIED,
                errors::DESTINATION_REFUSED
            )
        );
    }
    let lines: Vec<(u32, u16, String)> = host.logs.lock().unwrap().clone();
    let raised: Vec<_> = lines
        .iter()
        .filter(|(_, n, _)| *n == errors::DESTINATION_REFUSED)
        .collect();
    assert_eq!(raised.len(), 1);
    // It names the host and the role, never a path.
    assert!(
        raised[0].2.contains("idp.example.com")
            && raised[0].2.contains("token")
            && !raised[0].2.contains("/token")
    );
}

#[test]
fn an_unknown_key_at_login_is_retried_without_publishing_the_fetched_keys() {
    let p = Provider::new(settings(WIRED));
    p.hold_keys(
        parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"old","n":"$modulus","e":"AQAB"}]}"#)
            .unwrap()
            .set,
    );
    let held = p.keys().unwrap();
    let host = Host::new();
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    // The settings name no key-set URL, so the refetch first asks discovery where the keys are.
    host.answer(200, &[], DISCOVERY);
    host.answer(200, &[], JWKS);
    let reply = run_login(
        &host,
        &p,
        auth::LOGIN_COMPLETE,
        &complete_input(b"code=c", b"nonce-1", ISSUER),
    )
    .unwrap();
    assert_eq!(texts(&reply, tag::ID_SUBJECT).len(), 1);
    let urls: Vec<String> = host.sent().into_iter().map(|s| s.url).collect();
    assert_eq!(
        urls,
        [
            "https://idp.example.com/token",
            "https://idp.example.com/.well-known/openid-configuration",
            "https://idp.example.com/keys",
        ]
    );
    assert!(Arc::ptr_eq(&p.keys().unwrap(), &held));
}

fn plugin(extra: &str) -> Oidc {
    let text = format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"{extra}}}"#);
    Oidc::over(migrate::settle(text.as_bytes()).unwrap())
}

fn keyed_plugin(extra: &str) -> Oidc {
    plugin(&format!(
        r#","jwks_url":"https://idp.example.com/keys"{extra}{WIRED}"#
    ))
}

fn held_verdict(oidc: &Oidc) -> Verdict {
    let held = oidc.provider.keys();
    judge(
        &Host::new(),
        held.as_deref(),
        &bearer(),
        &good_token(""),
        NOW,
    )
    .unwrap()
}

#[test]
fn the_configured_role_claim_becomes_identity_groups() {
    let oidc = plugin(r#","role_claim":"roles""#);
    let token = good_token(r#","roles":["admin"],"groups":["other"]"#);
    let Verdict::Identity(identity) =
        judge(&Host::new(), Some(&keys()), &oidc.verifier, &token, NOW).unwrap()
    else {
        panic!("expected an identity");
    };
    let mut reply = busbar_plugin_sdk::records::Reply::new();
    verdict_answer(&mut reply, &identity).unwrap();
    assert_eq!(texts(&reply, tag::ID_GROUP), ["admin"]);
}

#[test]
fn a_browser_client_setting_leaves_the_bearer_audience_in_effect() {
    let oidc = plugin(&format!(r#","client_id":"{BROWSER_CLIENT_ID}""#));
    let host = Host::new();
    let keys = keys();
    let api_token = good_token("");
    let browser_token = jwt(
        HEADER,
        &claims_for_audience(BROWSER_CLIENT_ID, ""),
        GOOD_SIG,
    );
    assert!(matches!(
        judge(&host, Some(&keys), &oidc.verifier, &api_token, NOW).unwrap(),
        Verdict::Identity(_)
    ));
    assert_eq!(
        rejected_code(judge(
            &host,
            Some(&keys),
            &oidc.verifier,
            &browser_token,
            NOW
        )),
        Deny::BadCredential
    );
}

#[test]
fn key_fetch_negotiates_a_jwk_set_and_discovery_negotiates_json() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    let sent = host.sent();
    assert_eq!(sent[0].accept, b"application/json");
    assert_eq!(
        sent[1].accept,
        b"application/jwk-set+json, application/json"
    );
}

#[test]
fn warming_with_a_configured_key_url_survives_an_unreachable_provider() {
    let oidc = keyed_plugin("");
    let host = Host::new();
    host.unreachable(NeedErr::Unavailable);
    block_on(oidc.warm(&host))
        .expect("a key set that cannot be fetched at boot is an outage, not a refusal");
    assert!(oidc.provider.keys().is_none());
    assert!(host
        .logs()
        .iter()
        .any(|l| l.contains("key set could not be fetched")));
}

#[test]
fn warming_with_no_key_url_needs_the_discovery_document() {
    let oidc = plugin("");
    let host = Host::new();
    host.unreachable(NeedErr::Unavailable);
    let fail = block_on(oidc.warm(&host)).expect_err("nothing could ever verify");
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
    let host = Host::new();
    host.answer(200, &[], DISCOVERY);
    host.answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    let sent = host.sent();
    assert_eq!(
        sent.iter().map(|s| s.url.as_str()).collect::<Vec<_>>(),
        [
            "https://idp.example.com/.well-known/openid-configuration",
            "https://idp.example.com/keys",
        ]
    );
    assert!(sent
        .iter()
        .all(|s| s.method == "GET" && s.egress == egress::OPERATOR_INFRASTRUCTURE && s.trust == 0));
}

#[test]
fn warming_requires_discovery_to_supply_an_unconfigured_key_url() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(200, &[], SPARSE_DISCOVERY);
    let fail = block_on(oidc.warm(&host)).unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_PROTOCOL)
    );
    assert!(oidc.provider.discovered().is_none());
    assert!(oidc.provider.keys().is_none());
}

#[test]
fn warming_accepts_sparse_discovery_with_a_configured_key_url() {
    let oidc = plugin(r#","jwks_url":"https://idp.example.com/keys""#);
    let host = Host::new();
    host.answer(200, &[], JWKS)
        .answer(200, &[], SPARSE_DISCOVERY);
    block_on(oidc.warm(&host)).unwrap();
    assert!(oidc.provider.discovered().unwrap().jwks_uri.is_none());
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
}

#[test]
fn a_bad_login_endpoint_in_discovery_still_boots_and_no_login_is_sent_there() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(
        200,
        &[],
        r#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys","authorization_endpoint":"http://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token"}"#,
    )
    .answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    let found = oidc
        .provider
        .discovered()
        .expect("the document is published");
    assert!(found.authorization_endpoint.is_none());
    assert!(host
        .logs()
        .iter()
        .any(|l| l.contains("login endpoint is ignored") && !l.contains("http://")));
    let declined =
        run_login(&host, &oidc.provider, auth::LOGIN_BEGIN, &begin_input(&[])).unwrap_fail();
    assert_eq!(
        (declined.status(), declined.code()),
        (Status::REFUSED, refused::R_DENIED)
    );
}

#[test]
fn missing_provider_metadata_is_an_outage_with_status_and_retry_after() {
    let host = Host::new();
    host.answer(404, &[("retry-after", "30")], "Not Found");
    let discovery = block_on(plugin("").warm(&host)).unwrap_fail();

    let oidc = keyed_plugin("");
    host.answer(404, &[("retry-after", "60")], "Not Found");
    let jwks = block_on(oidc.refreshed(&host)).unwrap_fail();

    for (fail, retry_after) in [(discovery, 30), (jwks, 60)] {
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM)
        );
        let facts = fail.facts().collect::<Vec<_>>();
        assert!(facts.contains(&(fact::FACT_BACKEND_STATUS, 404)));
        assert!(facts.contains(&(fact::FACT_RETRY_AFTER_S, retry_after)));
    }
}

#[test]
fn a_redirect_from_discovery_or_the_key_set_is_a_failure_and_no_hop_is_followed() {
    let host = Host::new();
    host.answer(
        302,
        &[("location", "http://169.254.169.254/latest/meta-data/")],
        "",
    );
    let discovery = block_on(plugin("").warm(&host)).unwrap_fail();

    let oidc = keyed_plugin("");
    host.answer(307, &[("location", "https://127.0.0.1/keys")], "");
    let jwks = block_on(oidc.refreshed(&host)).unwrap_fail();

    for (fail, status) in [(discovery, 302), (jwks, 307)] {
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_UPSTREAM)
        );
        let facts = fail.facts().collect::<Vec<_>>();
        assert!(facts.contains(&(fact::FACT_BACKEND_STATUS, status)));
    }
    assert_eq!(
        host.sent().len(),
        2,
        "one request per fetch: a redirect's target is never dialled"
    );
}

#[test]
fn an_operator_ca_takes_the_issuer_documents_out_of_the_open_web_class() {
    // OPEN_WEB rejects added trust anchors; operator-CA fetches use OPERATOR_INFRASTRUCTURE on written origins and DEFAULT off-origin.
    let oidc = plugin(r#","ca_cert_pem":{"$trust":7}"#);
    let host = Host::new();
    host.answer(200, &[], DISCOVERY);
    host.answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    let sent = host.sent();
    assert_eq!(sent.len(), 2);
    assert!(sent
        .iter()
        .all(|s| s.method == "GET" && s.egress == egress::OPERATOR_INFRASTRUCTURE && s.trust == 7));
    let oidc = plugin(r#","ca_cert_pem":{"$trust":7}"#);
    let host = Host::new();
    host.answer(200, &[], OFF_ORIGIN_DISCOVERY);
    host.answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    let sent = host.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(
        (sent[1].url.as_str(), sent[1].egress, sent[1].trust),
        (OFF_ORIGIN_JWKS, egress::DEFAULT, 7)
    );
    let with_ca = migrate::settle(
        format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","ca_cert_pem":{{"$trust":7}}}}"#)
            .as_bytes(),
    )
    .unwrap();
    assert_eq!(with_ca.config.issuer_egress(), egress::DEFAULT);
    let without =
        migrate::settle(format!(r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}"}}"#).as_bytes())
            .unwrap();
    assert_eq!(without.config.issuer_egress(), egress::OPEN_WEB);
}

#[test]
fn a_discovered_public_key_set_on_another_host_is_fetched_under_the_ordinary_rules() {
    let oidc = plugin("");
    let host = Host {
        guard: Some(oidc.provider.config().operator_fetches()),
        ..Host::new()
    };
    host.answer(200, &[], OFF_ORIGIN_DISCOVERY);
    host.answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    let sent = host.sent();
    assert_eq!(
        sent.iter()
            .map(|s| (s.url.as_str(), s.egress))
            .collect::<Vec<_>>(),
        [
            (
                "https://idp.example.com/.well-known/openid-configuration",
                egress::OPERATOR_INFRASTRUCTURE
            ),
            (OFF_ORIGIN_JWKS, egress::OPEN_WEB),
        ]
    );
    assert_eq!(
        oidc.provider
            .config()
            .egress_for(OFF_ORIGIN_JWKS, egress::OPEN_WEB),
        egress::OPEN_WEB
    );
}

#[test]
fn a_private_key_set_is_reached_only_at_an_origin_the_operator_wrote() {
    const PRIVATE_DISCOVERY: &str =
        r#"{"issuer":"https://idp.example.com","jwks_uri":"https://10.0.0.7:8443/keys"}"#;
    let oidc = plugin("");
    let host = Host {
        guard: Some(oidc.provider.config().operator_fetches()),
        ..Host::new()
    };
    host.answer(200, &[], PRIVATE_DISCOVERY);
    host.answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert!(oidc.provider.keys().is_none(), "refused: no key set held");
    let sent = host.sent();
    assert_eq!(
        (sent[1].url.as_str(), sent[1].egress),
        ("https://10.0.0.7:8443/keys", egress::OPEN_WEB)
    );
    assert!(host.logs().iter().any(|line| line.contains(
        "the key-set endpoint at host 10.0.0.7 was refused by the host's destination guard"
    )));

    let oidc = plugin(r#","jwks_url":"https://10.0.0.7:8443/keys""#);
    let declared = oidc.provider.config().operator_fetches();
    assert!(declared
        .iter()
        .any(|url| url == "https://10.0.0.7:8443/keys"));
    let host = Host {
        guard: Some(declared),
        ..Host::new()
    };
    host.answer(200, &[], JWKS);
    host.answer(200, &[], SPARSE_DISCOVERY);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    let sent = host.sent();
    assert_eq!(
        (sent[0].url.as_str(), sent[0].egress),
        (
            "https://10.0.0.7:8443/keys",
            egress::OPERATOR_INFRASTRUCTURE
        )
    );
}

#[test]
fn a_discovery_document_naming_another_issuer_refuses_the_boot() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(
        200,
        &[],
        r#"{"issuer":"https://evil.example.com","jwks_uri":"https://evil.example.com/keys"}"#,
    );
    let fail = block_on(oidc.warm(&host)).expect_err("a poisoned document");
    assert_eq!(fail.code(), failed::F_PROTOCOL);
    assert!(oidc.provider.discovered().is_none() && host.sent().len() == 1);
}

#[test]
fn refresh_replaces_the_key_set_states_the_next_refresh_and_keeps_the_held_set_on_failure() {
    let oidc = keyed_plugin(r#","jwks_ttl_secs":900"#);
    oidc.provider.hold_keys(
        parse_fixture_keys(r#"{"keys":[{"kty":"RSA","kid":"old","n":"$modulus","e":"AQAB"}]}"#)
            .unwrap()
            .set,
    );
    let host = Host::new();
    host.answer(200, &[], JWKS);
    // The next refresh (F_NEXT_REFRESH_S) is the configured key-set lifetime.
    assert_eq!(block_on(oidc.refreshed(&host)).unwrap(), 900);
    let assert_k1_held = || {
        let keys = oidc.provider.keys().expect("the key set is held");
        let [key] = keys.keys.as_slice() else {
            panic!("expected exactly one key");
        };
        assert_eq!(key.kid.as_deref(), Some("k1"));
    };
    assert_k1_held();
    // A provider that is down leaves the keys it has, and the refresh fails for core to window.
    host.answer(503, &[("retry-after", "30")], "");
    let fail = block_on(oidc.refreshed(&host)).unwrap_fail();
    assert_eq!(fail.code(), failed::F_UPSTREAM);
    assert_k1_held();
    let held = oidc.provider.keys().unwrap();
    for body in [r#"{"keys":["junk"]}"#, MALFORMED_JWKS] {
        host.answer(200, &[], body);
        assert_eq!(
            block_on(oidc.refreshed(&host)).unwrap_fail().code(),
            failed::F_PROTOCOL
        );
        assert!(Arc::ptr_eq(&oidc.provider.keys().unwrap(), &held));
    }
}

#[test]
fn a_named_unsupported_curve_can_replace_the_held_signing_keys() {
    let oidc = keyed_plugin("");
    oidc.provider.hold_keys(keys());
    let host = Host::new();
    let coordinate = b64(&[1; 48]);
    host.answer(
        200,
        &[],
        &format!(
            r#"{{"keys":[{{"kty":"EC","kid":"other","crv":"P-384","x":"{coordinate}","y":"{coordinate}"}}]}}"#
        ),
    );
    block_on(oidc.refreshed(&host)).unwrap();
    let held = oidc.provider.keys().unwrap();
    assert_eq!(held.keys.len(), 1);
    assert_eq!(held.keys[0].crv.as_deref(), Some("P-384"));
}

#[test]
fn refresh_commits_a_new_discovered_key_source_only_with_its_keys() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    let held_discovery = oidc.provider.discovered().unwrap();
    let held_keys = oidc.provider.keys().unwrap();

    // Known /keys fails, discovery points to /current-keys, and fetching /current-keys fails.
    host.unreachable(NeedErr::Unavailable)
        .answer(200, &[], UPDATED_DISCOVERY)
        .unreachable(NeedErr::Unavailable);
    assert_eq!(
        block_on(oidc.refreshed(&host)).unwrap_fail().code(),
        failed::F_UNAVAILABLE
    );
    assert_eq!(
        host.sent().last().unwrap().url,
        "https://idp.example.com/current-keys"
    );
    assert!(Arc::ptr_eq(
        &oidc.provider.discovered().unwrap(),
        &held_discovery
    ));
    assert!(Arc::ptr_eq(&oidc.provider.keys().unwrap(), &held_keys));

    host.unreachable(NeedErr::Unavailable)
        .answer(200, &[], UPDATED_DISCOVERY)
        .answer(200, &[], JWKS);
    block_on(oidc.refreshed(&host)).unwrap();
    assert_eq!(
        oidc.provider.discovered().unwrap().jwks_uri.as_deref(),
        Some("https://idp.example.com/current-keys")
    );
    assert!(!Arc::ptr_eq(&oidc.provider.keys().unwrap(), &held_keys));
}

#[test]
fn an_overtaken_refresh_does_not_replace_the_rotated_keys() {
    let rotated = r#"{"keys":[{"kty":"RSA","kid":"rotated","n":"$modulus","e":"AQAB"}]}"#
        .replace("$modulus", test_modulus!());
    // Case 1: slow refresh fetches the unchanged key source while another refresh moves it.
    {
        let oidc = plugin("");
        let host = Host::new();
        host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
        block_on(oidc.warm(&host)).unwrap();

        let slow = Host {
            pause_calls: true,
            ..Host::new()
        };
        slow.answer(200, &[], JWKS).answer(200, &[], DISCOVERY);
        let mut overtaken = std::pin::pin!(oidc.provider.refresh(&slow));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(overtaken.as_mut().poll(&mut cx).is_pending());
        assert_eq!(slow.sent().len(), 1, "suspended on its key fetch");

        host.unreachable(NeedErr::Unavailable)
            .answer(200, &[], UPDATED_DISCOVERY)
            .answer(200, &[], &rotated);
        block_on(oidc.provider.refresh(&host)).unwrap();
        block_on(overtaken).unwrap();

        assert_eq!(
            oidc.provider.discovered().unwrap().jwks_uri.as_deref(),
            Some("https://idp.example.com/current-keys"),
        );
        let held = oidc.provider.keys().unwrap();
        assert_eq!(held.keys.len(), 1);
        assert_eq!(held.keys[0].kid.as_deref(), Some("rotated"));
    }

    // Case 2: slow refresh moves to an older key source while another refresh moves to current.
    {
        let slow_discovery = DISCOVERY.replace("/keys", "/older-keys");
        let oidc = plugin("");
        let host = Host::new();
        host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
        block_on(oidc.warm(&host)).unwrap();

        let slow = Host {
            pause_calls: true,
            ..Host::new()
        };
        slow.unreachable(NeedErr::Unavailable)
            .answer(200, &[], &slow_discovery)
            .answer(200, &[], JWKS);
        let mut overtaken = std::pin::pin!(oidc.provider.refresh(&slow));
        let mut cx = Context::from_waker(Waker::noop());
        for _ in 0..3 {
            assert!(overtaken.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(slow.sent().len(), 3, "suspended on its moved key fetch");

        host.unreachable(NeedErr::Unavailable)
            .answer(200, &[], UPDATED_DISCOVERY)
            .answer(200, &[], &rotated);
        block_on(oidc.provider.refresh(&host)).unwrap();
        block_on(overtaken).unwrap();

        assert_eq!(
            oidc.provider.discovered().unwrap().jwks_uri.as_deref(),
            Some("https://idp.example.com/current-keys"),
        );
        let held = oidc.provider.keys().unwrap();
        assert_eq!(held.keys.len(), 1);
        assert_eq!(held.keys[0].kid.as_deref(), Some("rotated"));
    }
}

#[test]
fn a_pending_login_key_retry_releases_its_replaced_snapshot() {
    let p = provider(r#","jwks_url":"https://idp.example.com/keys""#);
    let checked = p.keys().unwrap();
    let retired = Arc::downgrade(&checked);
    let host = Host {
        pause_calls: true,
        ..Host::new()
    };
    host.answer(200, &[], JWKS);
    let mut lookup = std::pin::pin!(p.login_keys(&host, Some(checked)));
    assert!(lookup
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending());
    p.hold_keys(JwkSet::default());
    assert!(retired.upgrade().is_none());
    assert!(block_on(lookup).unwrap().unwrap().keys.is_empty());
}

#[test]
fn overlapping_cold_discoveries_keep_and_return_the_installed_endpoints() {
    let p = Provider::new(settings(""));
    let first = Host {
        pause_calls: true,
        ..Host::new()
    };
    first.answer(200, &[], DISCOVERY);
    let mut lookup = std::pin::pin!(p.token_endpoint(&first));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(lookup.as_mut().poll(&mut cx).is_pending());

    let winner = Host::new();
    winner.answer(200, &[], &DISCOVERY.replace("/token", "/current-token"));
    let endpoint = block_on(p.token_endpoint(&winner)).unwrap();
    assert_eq!(
        endpoint.as_deref(),
        Some("https://idp.example.com/current-token")
    );
    assert_eq!(block_on(lookup).unwrap(), endpoint);
    assert_eq!(p.discovered().unwrap().token_endpoint, endpoint);
}

mod custody;

mod rc1_promises;

mod boundaries;
mod claims_json_contract;
mod credential_json_contract;

type VerdictFacts = (Vec<(u32, u64)>, Vec<(u32, String)>);

fn verdict_facts(reply: &busbar_plugin_sdk::records::Reply) -> VerdictFacts {
    let (mut facts, mut texts) = (Vec::new(), Vec::new());
    for rec in Records::new(reply.as_bytes()).filter_map(Result::ok) {
        if rec.tag == tag::FACT {
            let f: busbar_plugin_sdk::records::FactRec = rec.pod().expect("a FACT");
            facts.push((f.key, f.value));
        } else if rec.tag == tag::FACT_TEXT {
            let (head, text): (busbar_plugin_sdk::records::FactTextRec, &[u8]) =
                rec.pod_tail().expect("a FACT_TEXT");
            texts.push((head.key, String::from_utf8_lossy(text).into_owned()));
        }
    }
    (facts, texts)
}

fn answered_for(aud: &str) -> busbar_plugin_sdk::records::Reply {
    let identity = bearer()
        .validate(
            &value(&format!(
                r#"{{"iss":"{ISSUER}","aud":{aud},"sub":"s","exp":1900000000}}"#
            )),
            1,
        )
        .expect("a valid bearer");
    let mut reply = busbar_plugin_sdk::records::Reply::new();
    verdict_answer(&mut reply, &identity).expect("the answer fits");
    reply
}

#[test]
fn a_verified_bearer_states_its_standing_and_its_one_audience_as_verdict_facts() {
    for aud in [r#""api://busbar""#, r#"["api://busbar"]"#] {
        let (facts, texts) = verdict_facts(&answered_for(aud));
        assert!(
            facts.contains(&(
                auth::VF_LIVE_UNTIL,
                1_900_000_000 + crate::claims::CLOCK_SKEW_SECS as u64
            )),
            "VF_LIVE_UNTIL is the token's exp plus clock skew ({aud})"
        );
        assert!(facts.contains(&(auth::F_EXPIRES_AT_S, 1_900_000_000)));
        assert_eq!(
            texts,
            [(auth::VF_AUDIENCE, AUDIENCE.to_owned())],
            "VF_AUDIENCE is the one audience the token is bound to ({aud})"
        );
        assert!(
            !facts.iter().any(|(key, _)| *key == auth::VF_BOUND),
            "no sender-constraint proof was verified, so VF_BOUND is never stated"
        );
    }
}

#[test]
fn a_bearer_naming_several_audiences_states_none() {
    let (facts, texts) = verdict_facts(&answered_for(r#"["other","api://busbar"]"#));
    assert!(
        texts.iter().all(|(key, _)| *key != auth::VF_AUDIENCE),
        "the plugin does not know which audience the route wants"
    );
    assert!(facts.contains(&(
        auth::VF_LIVE_UNTIL,
        1_900_000_000 + crate::claims::CLOCK_SKEW_SECS as u64
    )));
    assert!(!facts.iter().any(|(key, _)| *key == auth::VF_BOUND));
}

#[test]
fn the_identity_names_its_one_audience_only_for_a_single_audience_token() {
    let aud = |v: &str| {
        value(&format!(
            r#"{{"iss":"{ISSUER}","aud":{v},"sub":"s","exp":1900000000}}"#
        ))
    };
    let one = bearer().validate(&aud(r#""api://busbar""#), 1).unwrap();
    assert_eq!(one.audience.as_deref(), Some(AUDIENCE));
    let listed_one = bearer().validate(&aud(r#"["api://busbar"]"#), 1).unwrap();
    assert_eq!(listed_one.audience.as_deref(), Some(AUDIENCE));
    let several = bearer()
        .validate(&aud(r#"["other","api://busbar"]"#), 1)
        .unwrap();
    assert_eq!(several.audience, None);
}

fn assert_presented(lines: &[(&str, &str)], expected: crate::Presented<'_>) {
    let headers = lines.iter().map(|&(name, value)| Header {
        name,
        value: value.as_bytes(),
    });
    assert_eq!(crate::presented(headers), expected, "{lines:?}");
}

#[test]
fn header_text_is_visible_ascii_space_or_tab_and_nothing_else() {
    assert_eq!(crate::header_text(b""), Some(""));
    assert_eq!(crate::header_text(b"Bearer abc"), Some("Bearer abc"));
    assert_eq!(crate::header_text(b"a\tb ~"), Some("a\tb ~"));
    for bad in [
        &b"Bearer \x7f"[..],
        b"Bearer \x1f",
        b"Bearer a\r\nb",
        b"Bearer a\n",
        b"Bearer \xc3\xa9",
        b"Bearer \xff",
        b"Bearer \x00",
    ] {
        assert_eq!(crate::header_text(bad), None, "{bad:?}");
    }
}

#[test]
fn the_bearer_scheme_is_case_insensitive_and_its_token_follows_one_or_more_spaces() {
    for text in [
        "Bearer abc",
        "bearer abc",
        "BEARER abc",
        "bEaReR abc",
        "Bearer    abc",
    ] {
        assert_eq!(crate::bearer_of_text(text), Some("abc"), "{text}");
    }
    // Every byte after the separator is the token.
    assert_eq!(crate::bearer_of_text("Bearer abc def"), Some("abc def"));
    assert_eq!(crate::bearer_of_text("Bearer  a.b.c "), Some("a.b.c "));
    for text in [
        "",
        "Bearer",
        "Bearer ",
        "Bearer     ",
        "Bearer\tabc",
        "Bearerabc",
        "Basic abc",
        "Bearers abc",
        " Bearer abc",
        "abc",
    ] {
        assert_eq!(crate::bearer_of_text(text), None, "{text:?}");
    }
}

#[test]
fn the_request_presents_one_bearer_none_or_several() {
    use crate::Presented;
    assert_presented(&[], Presented::None);
    assert_presented(&[("authorization", "Bearer abc")], Presented::Token("abc"));
    assert_presented(&[("authorization", "bearer abc")], Presented::Token("abc"));
    assert_presented(
        &[("authorization", "Bearer    abc")],
        Presented::Token("abc"),
    );
    assert_presented(&[("Authorization", "Bearer abc")], Presented::Token("abc"));
    // No token, another scheme, another line, or a byte that is not header text: not a Bearer.
    assert_presented(&[("authorization", "Bearer ")], Presented::None);
    assert_presented(&[("authorization", "Bearer")], Presented::None);
    assert_presented(&[("authorization", "Basic dXNlcjpwYXNz")], Presented::None);
    assert_presented(&[("x-authorization", "Bearer abc")], Presented::None);
    assert_presented(&[("authorization", "Bearer a\u{1}b")], Presented::None);
    assert_presented(&[("authorization", "Bearer a\u{7f}")], Presented::None);
    assert_presented(&[("authorization", "Bearer \u{e9}")], Presented::None);
    // Two Bearer lines cannot say which is meant, whatever their text or name case.
    assert_presented(
        &[
            ("authorization", "Bearer abc"),
            ("authorization", "Bearer def"),
        ],
        Presented::Several,
    );
    assert_presented(
        &[
            ("authorization", "Bearer abc"),
            ("Authorization", "bearer abc"),
        ],
        Presented::Several,
    );
    // A second Bearer line counts even when its token is not header text or is empty.
    assert_presented(
        &[
            ("authorization", "Bearer abc"),
            ("authorization", "Bearer \u{e9}"),
        ],
        Presented::Several,
    );
    assert_presented(
        &[
            ("authorization", "Bearer a\u{1}b"),
            ("authorization", "Bearer abc"),
        ],
        Presented::Several,
    );
    assert_presented(
        &[
            ("authorization", "Bearer "),
            ("authorization", "Bearer abc"),
        ],
        Presented::Several,
    );
    // One Bearer beside another scheme, in either order, is that Bearer.
    assert_presented(
        &[
            ("authorization", "Basic dXNlcjpwYXNz"),
            ("authorization", "Bearer abc"),
        ],
        Presented::Token("abc"),
    );
    assert_presented(
        &[
            ("authorization", "Bearer abc"),
            ("authorization", "Basic dXNlcjpwYXNz"),
        ],
        Presented::Token("abc"),
    );
}

#[test]
fn only_a_400_or_401_carrying_an_oauth_error_declines_the_login_every_other_answer_is_an_outage() {
    let p = provider(WIRED);
    let host = Host::new();
    let go = || {
        run_login(
            &host,
            &p,
            auth::LOGIN_COMPLETE,
            &complete_input(b"code=c", b"nonce-1", ISSUER),
        )
    };
    let declined = (Status::REFUSED, refused::R_DENIED);
    let outage = (Status::FAILED, failed::F_UPSTREAM);
    for (status, body, expected) in [
        (400, r#"{"error":"invalid_grant"}"#, declined),
        (400, r#"{"error":"invalid_request"}"#, declined),
        (401, r#"{"error":"invalid_client"}"#, declined),
        (401, r#"{"error":"unauthorized_client"}"#, declined),
        (500, r#"{"error":"invalid_grant"}"#, outage),
        (503, r#"{"error":"invalid_grant"}"#, outage),
        (429, r#"{"error":"invalid_grant"}"#, outage),
        (403, r#"{"error":"invalid_client"}"#, outage),
        (400, r#"{"error":"not_a_real_code"}"#, outage),
        (401, r#"{"error":"not_a_real_code"}"#, outage),
        (400, r#"{"error":7}"#, outage),
        (400, "not json", outage),
    ] {
        host.answer(status, &[], body);
        let fail = go().unwrap_fail();
        assert_eq!((fail.status(), fail.code()), expected, "{status} {body}");
        if expected == outage {
            assert!(
                fail.facts()
                    .any(|f| f == (fact::FACT_BACKEND_STATUS, u64::from(status))),
                "{status} {body}"
            );
        }
    }
}

#[test]
fn an_empty_client_secret_sends_no_client_secret_pair() {
    let p = provider(&format!(r#","client_secret":{{"$secret":5}}{WIRED}"#));
    let mut host = Host::new();
    host.secret = Some(Vec::new());
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    run_login(
        &host,
        &p,
        auth::LOGIN_COMPLETE,
        &complete_input(b"code=c", b"nonce-1", ISSUER),
    )
    .unwrap();
    let body = String::from_utf8(host.sent()[0].body.clone()).unwrap();
    assert!(!body.contains("client_secret"), "{body}");
    assert!(body.contains("code_verifier="), "{body}");
}

#[test]
fn settings_with_every_key_and_a_retired_one_settle_to_an_equal_canonical_config() {
    let bag = r#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys","role_claim":"roles","jwks_ttl_secs":900,"ca_cert_pem":{"$trust":1},"client_id":"browser-client","scopes":["profile","email"],"authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token","client_secret":{"$secret":2},"jwks_min_refetch_secs":60}"#;
    let settled = migrate::settle(bag.as_bytes()).unwrap();
    assert_eq!(settled.notes.len(), 1);
    let expected = Config {
        issuer: ISSUER.to_owned(),
        audience: AUDIENCE.to_owned(),
        jwks_url: Some("https://idp.example.com/keys".to_owned()),
        role_claim: Some("roles".to_owned()),
        subject_claim: None,
        jwks_ttl_secs: Some(900),
        trust: Some(1),
        client_id: Some(BROWSER_CLIENT_ID.to_owned()),
        scopes: vec!["profile".to_owned(), "email".to_owned()],
        authorization_endpoint: Some("https://idp.example.com/authorize".to_owned()),
        token_endpoint: Some("https://idp.example.com/token".to_owned()),
        client_secret: Some(2),
    };
    assert_eq!(settled.config, expected);
    let canonical = settled.canonical.expect("converted");
    assert!(!canonical.contains("jwks_min_refetch_secs"));
    let again = migrate::settle(canonical.as_bytes()).unwrap();
    assert_eq!(again.config, expected);
    assert!(again.canonical.is_none() && again.notes.is_empty());
}

#[test]
fn the_jwks_lifetime_defaults_to_an_hour_and_is_at_least_one_second() {
    assert_eq!(settings("").jwks_ttl_secs(), 3_600);
    assert_eq!(settings(r#","jwks_ttl_secs":0"#).jwks_ttl_secs(), 1);
    assert_eq!(settings(r#","jwks_ttl_secs":1"#).jwks_ttl_secs(), 1);
    assert_eq!(settings(r#","jwks_ttl_secs":900"#).jwks_ttl_secs(), 900);
}

fn ec_key_set(kid: &str, crv: &str, coordinate: &[u8]) -> JwkSet {
    let c = b64(coordinate);
    JwkSet::parse(
        format!(r#"{{"keys":[{{"kty":"EC","kid":"{kid}","crv":"{crv}","x":"{c}","y":"{c}"}}]}}"#)
            .as_bytes(),
    )
    .expect("test JWKS")
    .set
}

fn rejection_why(verdict: Result<Verdict, Fail>) -> String {
    match verdict.expect("a verdict") {
        Verdict::Rejected { why, .. } => why.to_string(),
        other => panic!("expected a rejection, got {other:?}"),
    }
}

#[test]
fn an_es256_token_reaches_the_host_as_es256_over_the_uncompressed_point() {
    let host = Host::new();
    let token = jwt(r#"{"alg":"ES256","kid":"e"}"#, &claims(""), GOOD_SIG);
    let set = ec_key_set("e", "P-256", &[1; 32]);
    let verdict = judge(&host, Some(&set), &bearer(), &token, NOW).unwrap();
    assert!(matches!(verdict, Verdict::Identity(_)), "{verdict:?}");
    let mut point = vec![0x04];
    point.extend_from_slice(&[1; 32]);
    point.extend_from_slice(&[1; 32]);
    assert_eq!(point.len(), 65);
    assert_eq!(host.checks(), [(Sig::Es256, SeenKey::EcPoint(point))]);
    // An RS256 token goes to the host as RS256 over the key's modulus and exponent.
    let host = Host::new();
    judge(&host, Some(&keys()), &bearer(), &good_token(""), NOW).unwrap();
    assert_eq!(
        host.checks(),
        [(
            Sig::Rs256,
            SeenKey::Rsa {
                n: URL_SAFE_NO_PAD.decode(test_modulus!()).unwrap(),
                e: vec![1, 0, 1],
            }
        )]
    );
}

#[test]
fn a_key_of_the_wrong_type_or_curve_is_refused_before_any_host_call() {
    let p384 = ec_key_set("p", "P-384", &[1; 48]);
    for (header, set, why) in [
        (
            r#"{"alg":"RS256","kid":"e"}"#,
            ec_key_set("e", "P-256", &[1; 32]),
            Why::Kty,
        ),
        (r#"{"alg":"ES256","kid":"k1"}"#, keys(), Why::Kty),
        (r#"{"alg":"ES256","kid":"p"}"#, p384, Why::Curve),
    ] {
        let host = Host::new();
        let token = jwt(header, &claims(""), GOOD_SIG);
        let verdict = judge(&host, Some(&set), &bearer(), &token, NOW);
        let words = rejection_why(verdict);
        assert!(words.contains(why.words()), "{header}: {words}");
        assert!(host.checks().is_empty(), "{header}");
    }
}

fn rollover_modulus() -> String {
    format!(
        "{}Q",
        test_modulus!()
            .strip_suffix('w')
            .expect("the fixture modulus ends in w")
    )
}

#[test]
fn keys_sharing_a_kid_are_each_tried_in_order_until_one_verifies() {
    let first = test_modulus!();
    let second = rollover_modulus();
    let (n1, n2) = (
        URL_SAFE_NO_PAD.decode(first).unwrap(),
        URL_SAFE_NO_PAD.decode(&second).unwrap(),
    );
    assert_ne!(n1, n2);
    let set = |a: &str, b: &str| {
        JwkSet::parse(
            format!(
                r#"{{"keys":[{{"kty":"RSA","kid":"k1","n":"{a}","e":"AQAB"}},{{"kty":"RSA","kid":"k1","n":"{b}","e":"AQAB"}}]}}"#
            )
            .as_bytes(),
        )
        .expect("test JWKS")
        .set
    };
    let asked = |n: &[u8]| {
        (
            Sig::Rs256,
            SeenKey::Rsa {
                n: n.to_vec(),
                e: vec![1, 0, 1],
            },
        )
    };
    let token = good_token("");
    // The host rejects the first key and accepts the second: the token verifies, both keys asked in order.
    let host = Host {
        only_rsa_n: Some(n2.clone()),
        ..Host::new()
    };
    let verdict = judge(&host, Some(&set(first, &second)), &bearer(), &token, NOW).unwrap();
    assert!(matches!(verdict, Verdict::Identity(_)), "{verdict:?}");
    assert_eq!(host.checks(), [asked(&n1), asked(&n2)]);
    // The accepting key first: nothing more is asked.
    let host = Host {
        only_rsa_n: Some(n2.clone()),
        ..Host::new()
    };
    let verdict = judge(&host, Some(&set(&second, first)), &bearer(), &token, NOW).unwrap();
    assert!(matches!(verdict, Verdict::Identity(_)), "{verdict:?}");
    assert_eq!(host.checks(), [asked(&n2)]);
    // No key verifies: every key was asked, and the token is a bad credential.
    let host = Host {
        only_rsa_n: Some(vec![1]),
        ..Host::new()
    };
    let verdict = judge(&host, Some(&set(first, &second)), &bearer(), &token, NOW);
    assert_eq!(rejected_code(verdict), Deny::BadCredential);
    assert_eq!(host.checks(), [asked(&n1), asked(&n2)]);
}

#[test]
fn a_plaintext_authorization_endpoint_is_accepted_for_loopback_hosts_only() {
    let cfg = settings("");
    let discovery = |host: &str| {
        format!(r#"{{"issuer":"{ISSUER}","authorization_endpoint":"http://{host}/a"}}"#)
    };
    for host in [
        "localhost",
        "LOCALHOST",
        "a.localhost",
        "localhost.",
        "localhost:8080",
        "[::1]",
        "127.0.0.1",
        "127.1.2.3",
    ] {
        let (found, notes) = parse_discovery(discovery(host).as_bytes(), &cfg).unwrap();
        assert!(
            found.authorization_endpoint.is_some() && notes.is_empty(),
            "{host}"
        );
    }
    for host in [
        "evillocalhost",
        "localhost.evil.com",
        "127.0.0.1.evil.com",
        "notlocalhost.",
        "example.com",
        "0.0.0.0",
        "[2001:db8::1]",
    ] {
        // Never published, so no login can redirect a browser there in plaintext.
        let (found, notes) = parse_discovery(discovery(host).as_bytes(), &cfg).unwrap();
        assert!(
            found.authorization_endpoint.is_none() && notes.len() == 1,
            "{host}"
        );
    }
}

fn answered_for_audience_of_len(len: usize) -> busbar_plugin_sdk::records::Reply {
    let audience = "a".repeat(len);
    let identity = Verifier::new(ISSUER, &audience, "groups")
        .validate(
            &value(&format!(
                r#"{{"iss":"{ISSUER}","aud":"{audience}","sub":"s","exp":1900000000}}"#
            )),
            1,
        )
        .expect("a valid bearer");
    assert_eq!(identity.audience.as_deref().map(str::len), Some(len));
    let mut reply = busbar_plugin_sdk::records::Reply::new();
    verdict_answer(&mut reply, &identity).expect("the answer fits");
    reply
}

#[test]
fn an_audience_longer_than_512_bytes_states_no_vf_audience() {
    let (facts, texts) = verdict_facts(&answered_for_audience_of_len(512));
    assert_eq!(texts, [(auth::VF_AUDIENCE, "a".repeat(512))]);
    assert!(facts.contains(&(
        auth::VF_LIVE_UNTIL,
        1_900_000_000 + crate::claims::CLOCK_SKEW_SECS as u64
    )));
    let (facts, texts) = verdict_facts(&answered_for_audience_of_len(513));
    assert!(texts.iter().all(|(key, _)| *key != auth::VF_AUDIENCE));
    assert!(facts.contains(&(
        auth::VF_LIVE_UNTIL,
        1_900_000_000 + crate::claims::CLOCK_SKEW_SECS as u64
    )));
}

const OKP_KEY: &str =
    r#"{"kty":"OKP","crv":"Ed25519","kid":"ed","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;

fn akp_key() -> String {
    format!(
        r#"{{"kty":"AKP","alg":"ML-DSA-44","kid":"pq","pub":"{}"}}"#,
        b64(&[7u8; 1312])
    )
}

#[test]
fn okp_and_akp_keys_are_not_admitted_to_the_key_set() {
    let akp = akp_key();
    let parsed = parse_fixture_keys(&format!(
        r#"{{"keys":[{OKP_KEY},{akp},{{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"}}]}}"#
    ))
    .unwrap();
    let kinds: Vec<_> = parsed.set.keys.iter().map(|key| key.kty.as_str()).collect();
    assert_eq!(kinds, ["RSA"]);
    assert_eq!(parsed.set.select(Some("ed"), ALG_RS256).count(), 0);
    assert_eq!(parsed.set.select(Some("pq"), ALG_RS256).count(), 0);
}

#[test]
fn a_key_set_of_only_okp_and_akp_keys_withdraws_the_signing_keys() {
    let akp = akp_key();
    for body in [
        format!(r#"{{"keys":[{OKP_KEY}]}}"#),
        format!(r#"{{"keys":[{akp}]}}"#),
        format!(r#"{{"keys":[{OKP_KEY},{akp}]}}"#),
    ] {
        let parsed = JwkSet::parse(body.as_bytes());
        assert!(parsed.is_ok(), "{body}");
        let parsed = parsed.unwrap();
        assert!(parsed.set.keys.is_empty(), "{body}");
        assert!(parsed.unsupported > 0, "{body}");
    }
}

#[test]
fn rsa_and_ec_keys_are_still_admitted_beside_unsupported_ones() {
    let (x, y) = (b64(&[1u8; 32]), b64(&[2u8; 32]));
    let ec = format!(r#"{{"kty":"EC","kid":"e","crv":"P-256","x":"{x}","y":"{y}"}}"#);
    let parsed = parse_fixture_keys(&format!(
        r#"{{"keys":[{OKP_KEY},{{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"}},{ec}]}}"#
    ))
    .unwrap();
    assert_eq!(parsed.set.keys.len(), 2);
    assert_eq!(parsed.set.select(Some("k1"), ALG_RS256).count(), 1);
    assert_eq!(parsed.set.select(Some("e"), "ES256").count(), 1);
}

#[test]
fn the_skipped_key_notice_is_rate_limited_and_names_only_kid_and_kty() {
    let parsed = parse_fixture_keys(&format!(
        r#"{{"keys":[{OKP_KEY},{},{{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"}}]}}"#,
        akp_key()
    ))
    .unwrap();
    assert_eq!(parsed.unsupported, 2);
    assert_eq!(
        parsed.skipped,
        [
            (Some("ed".to_owned()), "OKP".to_owned()),
            (Some("pq".to_owned()), "AKP".to_owned())
        ]
    );
    let line = crate::keys::skip_line(&parsed, 3);
    assert!(line.contains("\"ed\"") && line.contains("\"AKP\"") && line.contains("3 earlier"));
    assert!(
        !line.contains("11qYAYKx") && !line.contains("BwcH"),
        "{line}"
    );
    let limit = crate::keys::SkipLog::default();
    assert_eq!(limit.admit(1_000), Some(0));
    assert_eq!(limit.admit(1_001), None);
    assert_eq!(limit.admit(1_299), None);
    assert_eq!(limit.admit(1_300), Some(2));
}

#[test]
fn a_provider_that_moves_to_eddsa_and_withdraws_its_rsa_keys_stops_verifying_with_them() {
    let oidc = keyed_plugin("");
    oidc.provider.hold_keys(keys());
    assert!(matches!(held_verdict(&oidc), Verdict::Identity(_)));
    let host = Host::new();
    host.answer(200, &[], &format!(r#"{{"keys":[{OKP_KEY}]}}"#));
    assert!(
        block_on(oidc.refreshed(&host)).is_ok(),
        "an OKP-only key set is a withdrawal, not a failed refresh"
    );
    assert!(oidc
        .provider
        .keys()
        .is_some_and(|held| held.keys.is_empty()));
    assert_eq!(held_verdict(&oidc), Verdict::KeysStale);
}

#[test]
fn a_refresh_with_only_malformed_unsupported_keys_retains_the_active_key_set() {
    let oidc = keyed_plugin("");
    oidc.provider.hold_keys(keys());
    assert!(matches!(held_verdict(&oidc), Verdict::Identity(_)));
    for malformed in [
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519"}]}"#,
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"Aw"}]}"#,
        r#"{"keys":[{"kty":"AKP"}]}"#,
        r#"{"keys":[{"kty":"UNKNOWN"}]}"#,
    ] {
        let host = Host::new();
        host.answer(200, &[], malformed);
        let fail = block_on(oidc.refreshed(&host)).unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::FAILED, failed::F_PROTOCOL),
            "{malformed}"
        );
        assert!(
            oidc.provider
                .keys()
                .is_some_and(|held| held.keys.len() == 1),
            "{malformed}: working keys must stay active"
        );
        assert!(
            matches!(held_verdict(&oidc), Verdict::Identity(_)),
            "{malformed}: valid sign-ins must keep working"
        );
    }

    // A malformed unsupported entry beside a valid RSA key counts as malformed, not unsupported,
    // and never enters the active set.
    let mixed = parse_fixture_keys(
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"bad"},{"kty":"RSA","kid":"k1","n":"$modulus","e":"AQAB"}]}"#,
    )
    .unwrap();
    assert_eq!(
        (mixed.unsupported, mixed.malformed, mixed.set.keys.len()),
        (0, 1, 1)
    );
    assert_eq!(mixed.set.select(Some("bad"), ALG_RS256).count(), 0);
}

fn stated_authorization(oidc: &Oidc) -> Vec<&str> {
    busbar_plugin_sdk::typed::auth::Auth::authorization_endpoint(oidc)
        .into_iter()
        .collect()
}

#[test]
fn a_new_authorization_origin_takes_effect_only_on_reload() {
    let host = Host::new();
    let changed = DISCOVERY.replace("idp.example.com/authorize", "login.example.com/authorize");
    let oidc = plugin("");
    host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    host.answer(200, &[], JWKS).answer(200, &[], &changed);
    block_on(oidc.refreshed(&host)).unwrap();
    let reloaded = plugin("");
    host.answer(200, &[], &changed).answer(200, &[], JWKS);
    block_on(reloaded.warm(&host)).unwrap();
    for (instance, expected) in [
        (&oidc, "https://idp.example.com/authorize"),
        (&reloaded, "https://login.example.com/authorize"),
    ] {
        assert_eq!(stated_authorization(instance), [expected]);
        let reply = run_login(
            &host,
            &instance.provider,
            auth::LOGIN_BEGIN,
            &begin_input(&[]),
        )
        .unwrap();
        assert!(texts(&reply, auth::tag::REDIRECT)[0].starts_with(&format!("{expected}?")));
    }
}

#[test]
fn an_issuer_only_instance_states_its_discovered_authorization_endpoint_once() {
    let oidc = plugin("");
    let host = Host::new();
    host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert_eq!(
        stated_authorization(&oidc),
        ["https://idp.example.com/authorize"]
    );
    assert_eq!(host.sent().len(), 2, "discovery and the key set, as before");
}

#[test]
fn a_configured_authorization_endpoint_is_not_stated() {
    let oidc = plugin(r#","authorization_endpoint":"https://idp.example.com/authorize""#);
    let host = Host::new();
    host.answer(200, &[], DISCOVERY).answer(200, &[], JWKS);
    block_on(oidc.warm(&host)).unwrap();
    assert!(stated_authorization(&oidc).is_empty());

    let wired = plugin(&format!(
        r#","jwks_url":"https://idp.example.com/keys"{WIRED}"#
    ));
    let host = Host::new();
    host.answer(200, &[], JWKS);
    block_on(wired.warm(&host)).unwrap();
    assert!(stated_authorization(&wired).is_empty());
}

#[test]
fn nothing_is_stated_when_discovery_named_no_authorization_endpoint() {
    let oidc = plugin(r#","jwks_url":"https://idp.example.com/keys""#);
    let host = Host::new();
    host.answer(200, &[], JWKS)
        .answer(200, &[], SPARSE_DISCOVERY);
    block_on(oidc.warm(&host)).unwrap();
    assert!(stated_authorization(&oidc).is_empty());

    host.answer(200, &[], JWKS).answer(200, &[], DISCOVERY);
    block_on(oidc.refreshed(&host)).unwrap();
    assert!(stated_authorization(&oidc).is_empty());
    assert_eq!(
        run_login(&host, &oidc.provider, auth::LOGIN_BEGIN, &begin_input(&[]))
            .unwrap_fail()
            .code(),
        refused::R_DENIED
    );

    let unreached = plugin(r#","jwks_url":"https://idp.example.com/keys""#);
    let host = Host::new();
    host.unreachable(NeedErr::Unavailable)
        .unreachable(NeedErr::Unavailable);
    block_on(unreached.warm(&host)).expect("a configured key URL survives an unreachable provider");
    assert!(stated_authorization(&unreached).is_empty());
    let fail = run_login(
        &host,
        &unreached.provider,
        auth::LOGIN_BEGIN,
        &begin_input(&[]),
    )
    .unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (Status::FAILED, failed::F_UNAVAILABLE)
    );
}

#[test]
fn complete_enforces_callback_iss_mixup_defence() {
    let p = provider(WIRED);
    let host = Host::new();
    // Matching callback iss is accepted.
    host.answer(200, &[], &token_answer(&id_token("", GOOD_SIG)));
    let matching = complete_input(
        b"code=c&iss=https%3A%2F%2Fidp.example.com",
        b"nonce-1",
        ISSUER,
    );
    assert!(run_login(&host, &p, auth::LOGIN_COMPLETE, &matching).is_ok());

    // Mismatched callback iss is refused as a security check before any token exchange.
    let wrong = complete_input(
        b"code=c&iss=https%3A%2F%2Fother.example.com",
        b"nonce-1",
        ISSUER,
    );
    let fail = run_login(&host, &p, auth::LOGIN_COMPLETE, &wrong).unwrap_fail();
    assert_eq!(
        (fail.status(), fail.code()),
        (
            Status::REFUSED,
            busbar_plugin_sdk::typed::Fail::from(Deny::SecurityCheck).code()
        )
    );
    assert_eq!(host.sent().len(), 1, "no token request sent on wrong iss");

    // Repeated or non-UTF-8 callback iss is refused as invalid.
    for query in [
        &b"code=c&iss=https%3A%2F%2Fidp.example.com&iss=https%3A%2F%2Fidp.example.com"[..],
        &b"code=c&iss=%ff"[..],
    ] {
        let bad = complete_input(query, b"nonce-1", ISSUER);
        let fail = run_login(&host, &p, auth::LOGIN_COMPLETE, &bad).unwrap_fail();
        assert_eq!(
            (fail.status(), fail.code()),
            (Status::REFUSED, refused::R_INVALID)
        );
    }
}

#[test]
fn configured_authorization_endpoint_requires_https_outside_loopback() {
    let plain = format!(
        r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","authorization_endpoint":"http://idp.example.com/authorize"}}"#
    );
    let err = migrate::settle(plain.as_bytes()).unwrap_err();
    assert_eq!(err.code(), refused::R_CONFIG);
    assert!(
        err.text().contains("HTTPS outside loopback"),
        "{}",
        err.text()
    );

    for ok_url in [
        "https://idp.example.com/authorize",
        "http://127.0.0.1:8080/authorize",
        "http://[::1]:8080/authorize",
        "http://localhost/authorize",
    ] {
        let raw = format!(
            r#"{{"issuer":"{ISSUER}","audience":"{AUDIENCE}","authorization_endpoint":"{ok_url}"}}"#
        );
        assert!(migrate::settle(raw.as_bytes()).is_ok(), "{ok_url}");
    }
}

#[test]
fn egress_for_distinguishes_scheme_and_port_on_same_host() {
    let cfg = settings(r#","jwks_url":"https://idp.example.com/keys""#);
    assert_eq!(
        cfg.egress_for("https://idp.example.com:443/other", egress::OPEN_WEB),
        egress::OPERATOR_INFRASTRUCTURE
    );
    assert_eq!(
        cfg.egress_for("http://idp.example.com/keys", egress::OPEN_WEB),
        egress::OPEN_WEB
    );
    assert_eq!(
        cfg.egress_for("https://idp.example.com:8443/keys", egress::OPEN_WEB),
        egress::OPEN_WEB
    );
}

#[test]
fn rsa_modulus_size_limits_are_checked_at_2048_and_8192_bit_edges() {
    let make_modulus = |bits: usize| -> String {
        let len = bits.div_ceil(8);
        let mut bytes = vec![0u8; len];
        let top_bit = (bits - 1) % 8;
        bytes[0] = 1u8 << top_bit;
        bytes[len - 1] |= 1;
        b64(&bytes)
    };
    for (bits, usable) in [(2047, false), (2048, true), (8192, true), (8193, false)] {
        let n = make_modulus(bits);
        let body = format!(r#"{{"keys":[{{"kty":"RSA","kid":"k","n":"{n}","e":"AQAB"}}]}}"#);
        let parsed = JwkSet::parse(body.as_bytes());
        assert_eq!(
            parsed.is_ok(),
            usable,
            "RSA modulus of {bits} bits should have usable={usable}"
        );
    }
}

#[test]
fn refresh_fetches_known_keys_before_discovery_and_logs_transport_failures() {
    let oidc = plugin(r#","jwks_url":"https://idp.example.com/keys""#);
    let host = Host::new();
    host.answer(200, &[], JWKS)
        .unreachable(NeedErr::Unavailable);
    block_on(oidc.refreshed(&host)).unwrap();
    assert_eq!(oidc.provider.keys().map(|k| k.keys.len()), Some(1));
    assert_eq!(host.sent()[0].url, "https://idp.example.com/keys");
    assert!(host
        .logs()
        .iter()
        .any(|l| l.contains("discovery endpoint could not be reached")));

    let keyed = keyed_plugin("");
    let host = Host::new();
    host.unreachable(NeedErr::Unavailable);
    let fail = block_on(keyed.refreshed(&host)).unwrap_fail();
    assert!(fail.text().contains("key-set"), "{}", fail.text());
    assert!(host
        .logs()
        .iter()
        .any(|l| l.contains("key-set endpoint could not be reached")));
}

#[test]
fn key_bound_access_tokens_with_cnf_are_refused() {
    let bound_dpop = value(&format!(
        r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"s","exp":1900000000,"cnf":{{"jkt":"abc"}}}}"#
    ));
    let bound_mtls = value(&format!(
        r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"s","exp":1900000000,"cnf":{{"x5t#S256":"xyz"}}}}"#
    ));
    let null_cnf = value(&format!(
        r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"s","exp":1900000000,"cnf":null}}"#
    ));
    assert!(matches!(
        bearer().validate(&bound_dpop, 1),
        Err(Rejection::Claims(msg)) if msg.contains("cnf")
    ));
    assert!(matches!(
        bearer().validate(&bound_mtls, 1),
        Err(Rejection::Claims(msg)) if msg.contains("cnf")
    ));
    assert!(bearer().validate(&null_cnf, 1).is_ok());
}

mod hotpath;
