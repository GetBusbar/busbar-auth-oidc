// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the module makes of a request's answer, in 1.5.5's words, and the requests it builds.

use super::*;
use busbar_contract::abi::host::conn::connector::{
    DIRECTION_OUTBOUND, EGRESS_DEFAULT, EGRESS_OPEN_WEB,
};
use busbar_contract::abi::sdk::cred::FormBody;

const URL: &str = "https://idp.example/jwks";

#[test]
fn jwks_body_over_the_cap_is_refused() {
    let cap = 16usize;
    let err = capped_for(NEED_JWKS, URL, vec![b'x'; cap * 2], cap).unwrap_err();
    assert_eq!(
        err,
        "https://idp.example/jwks JWKS body exceeds the 16-byte cap"
    );
}

#[test]
fn jwks_body_exactly_at_the_cap_is_accepted() {
    let cap = 16usize;
    assert_eq!(
        capped_for(NEED_JWKS, URL, vec![b'x'; cap], cap)
            .unwrap()
            .len(),
        cap
    );
}

#[test]
fn a_non_utf8_jwks_body_is_a_clean_error_not_a_panic() {
    let err = capped_for(NEED_JWKS, URL, vec![0xff, 0xfe], 1024).unwrap_err();
    assert_eq!(err, "https://idp.example/jwks JWKS body is not UTF-8");
}

#[test]
fn response_errors_name_the_document_and_never_quote_its_body() {
    for (need, name) in [
        (NEED_DISCOVERY, "discovery"),
        (NEED_JWKS, "JWKS"),
        (NEED_TOKEN, "token response"),
    ] {
        let cap = 32;
        assert_eq!(
            capped_for(need, URL, vec![b'x'; cap], cap).unwrap(),
            "x".repeat(cap)
        );
        let over = capped_for(need, URL, vec![b'x'; cap + 1], cap).unwrap_err();
        assert_eq!(
            over,
            format!("{URL} {name} body exceeds the {cap}-byte cap")
        );
        let utf8 = capped_for(need, URL, b"PrivateDocumentMarker\xff".to_vec(), cap).unwrap_err();
        assert_eq!(utf8, format!("{URL} {name} body is not UTF-8"));
        assert!(!utf8.contains("PrivateDocumentMarker"));
    }
}

/// The 1 MiB cap applies to every document, at exactly 1.5.5's size.
#[test]
fn a_document_over_one_mebibyte_is_refused() {
    assert_eq!(MAX_JWKS_BYTES, 1024 * 1024);
    let err = document(URL, 200, vec![b' '; MAX_JWKS_BYTES + 1]).unwrap_err();
    assert_eq!(
        err,
        "https://idp.example/jwks JWKS body exceeds the 1048576-byte cap"
    );
    assert!(document(URL, 200, vec![b' '; MAX_JWKS_BYTES]).is_ok());
}

/// A non-2xx answer names its status as 1.5.5's client printed it: the code and its canonical
#[test]
fn a_non_2xx_answer_names_its_status_as_1_5_5_did() {
    assert_eq!(
        document(URL, 404, b"nope".to_vec()).unwrap_err(),
        "https://idp.example/jwks returned HTTP 404 Not Found"
    );
    assert_eq!(
        document(URL, 503, Vec::new()).unwrap_err(),
        "https://idp.example/jwks returned HTTP 503 Service Unavailable"
    );
    assert_eq!(
        document(URL, 299, b"{}".to_vec()).as_deref(),
        Ok("{}"),
        "every 2xx is a success"
    );
    assert_eq!(
        document(URL, 599, Vec::new()).unwrap_err(),
        "https://idp.example/jwks returned HTTP 599 <unknown status code>"
    );
    assert_eq!(
        document(URL, 302, Vec::new()).unwrap_err(),
        "https://idp.example/jwks returned HTTP 302 Found"
    );
}

#[test]
fn a_request_that_got_no_answer_keeps_1_5_5_s_prefix() {
    assert_eq!(
        failed(URL, "the connection was refused"),
        "request to https://idp.example/jwks failed: the connection was refused"
    );
}

fn form() -> FormBody {
    FormBody::new()
        .public("grant_type", "authorization_code")
        .public("code", "a b&c")
        .sealed(
            "client_secret",
            &busbar_contract::abi::sdk::test_support::chip::cred("s3cret"),
        )
}

#[test]
fn the_token_exchange_is_a_url_encoded_form_post_to_the_endpoint_path() {
    let url = url::Url::parse("https://idp.example/token?p=b2c").unwrap();
    let ex = post_exchange(&url, &form()).expect("frames");
    let head = busbar_contract::abi::sdk::test_support::chip::framed_head(&ex);
    assert!(head.starts_with(b"POST/token?p=b2c"), "{head:?}");

    assert_eq!(
        ex.framed_fields(),
        vec![
            (
                &b"content-type"[..],
                &b"application/x-www-form-urlencoded"[..]
            ),
            (&b"accept"[..], &b"*/*"[..]),
        ]
    );
    assert_eq!(
        crate::script::wire_text(&form()),
        "grant_type=authorization_code&code=a+b%26c&client_secret=s3cret"
    );
}

#[test]
fn a_document_get_names_the_path_and_query() {
    let url = url::Url::parse("https://idp.example/tenant/keys?appid=1").unwrap();
    let r = get_request(&url);
    assert_eq!(
        (r.method.as_slice(), r.target.as_slice()),
        (&b"GET"[..], &b"/tenant/keys?appid=1"[..])
    );
    assert!(r.body.is_empty());
}

/// HTTPS-ONLY, as 1.5.5's client was: a plaintext URL is refused before anything is asked of the
#[test]
fn every_request_is_https_only_and_needs_the_host_connector() {
    let mut io = HostIo::new(None, Ticket::NONE, IoState::default());
    assert_eq!(
        io.get(Doc::Jwks, "http://idp.example/jwks"),
        Poll::Ready(Err(
            "request to http://idp.example/jwks failed: URL scheme is not allowed".to_string()
        ))
    );
    assert_eq!(
        io.get(Doc::Discovery, URL),
        Poll::Ready(Err(
            "request to https://idp.example/jwks failed: the instance was handed no connector"
                .to_string()
        ))
    );
    assert_eq!(
        io.caller(),
        None,
        "a ticketless call is no caller that may pend"
    );
}

/// THE NEEDS: three outbound needs — discovery and the JWKS in the `open-web` class (https only, a
#[test]
fn the_needs_are_outbound_in_their_class_and_name_no_ca() {
    assert_eq!(NEEDS.len(), 3);
    for (i, n) in NEEDS.iter().enumerate() {
        assert_eq!(n.direction, DIRECTION_OUTBOUND, "need {i}");
        let class = if i as u32 == NEED_TOKEN {
            EGRESS_DEFAULT
        } else {
            EGRESS_OPEN_WEB
        };
        assert_eq!(n.egress_class, class, "need {i}");
        assert_eq!(n.transport.len, "http".len(), "need {i}");
        assert_eq!(
            n.trust_from.len, 0,
            "need {i}: busbar's trust store, no plugin CA"
        );
        assert_eq!(n.timeout_ms, FETCH_TIMEOUT_MS, "need {i}");
    }
    assert_eq!(
        NEEDS[NEED_DISCOVERY as usize].target_from.len,
        "settings.issuer".len()
    );
    assert_eq!(NEEDS[NEED_JWKS as usize].target_from.len, 0);
    assert_eq!(NEEDS[NEED_TOKEN as usize].target_from.len, 0);
}

/// Whether the plugin hands this token endpoint to its host connector after its own scheme check.
fn token_admitted(url: &str) -> bool {
    let mut io = HostIo::new(None, Ticket::NONE, IoState::default());
    match io.post(url, &form()).map(|r| r.map(|_| ())) {
        Poll::Ready(Err(e)) => {
            assert!(
                e.ends_with("URL scheme is not allowed")
                    || e.ends_with("the instance was handed no connector"),
                "{url}: {e}"
            );
            e.ends_with("the instance was handed no connector")
        }
        other => panic!("{url}: a hostless HostIo answers at once: {other:?}"),
    }
}

/// Private IdP token endpoints over plain http, as an on-prem operator configured them in 1.5.5.
const PRIVATE_HTTP: &[&str] = &[
    "http://10.1.2.3/token",
    "http://172.16.0.9:8080/oauth2/token",
    "http://192.168.1.20:8443/token",
    "http://100.64.0.7/token",
    "http://[fd00::5]/token",
];

/// Loopback IdP token endpoints over plain http.
const LOOPBACK_HTTP: &[&str] = &["http://127.0.0.1:8443/token", "http://localhost:8080/token"];

/// RED before the trust store: a PRIVATE plaintext token endpoint took the client secret in clear.
/// Credentials now cross in clear to loopback only; a private IdP uses https.
#[test]
fn http_carries_the_client_secret_only_to_loopback() {
    for url in PRIVATE_HTTP {
        assert!(!token_admitted(url), "{url}");
    }
    for url in LOOPBACK_HTTP {
        assert!(token_admitted(url), "{url}");
    }
}

/// HTTP TO A PUBLIC HOST IS REFUSED (1.5.5 `vet_hop_url`: "public host must be https"), by the
#[test]
fn http_to_a_public_token_endpoint_is_refused_before_the_host_is_asked() {
    let mut io = HostIo::new(None, Ticket::NONE, IoState::default());
    for url in [
        "http://idp.example.com/token",
        "http://login.microsoftonline.com/tenant/oauth2/v2.0/token",
        "http://93.184.216.34/token",
        "http://[2001:db8::1]/token",
        "http://idp.corp.internal/token",
    ] {
        assert_eq!(
            io.post(url, &form()).map(|r| r.map(|_| ())),
            Poll::Ready(Err(format!(
                "request to {url} failed: URL scheme is not allowed"
            ))),
        );
        assert!(!token_admitted(url), "{url}");
    }
}

/// HTTPS public token endpoints reach the host connector.
#[test]
fn https_to_a_public_token_endpoint_is_admitted() {
    for url in [
        "https://idp.example.com/token",
        "https://login.microsoftonline.com/tenant/oauth2/v2.0/token",
    ] {
        assert!(token_admitted(url), "{url}");
    }
}

/// DISCOVERY AND THE JWKS STAY HTTPS ONLY, to a private host as to a public one (1.5.5's fetcher
#[test]
fn documents_stay_https_only_whatever_the_host() {
    let mut io = HostIo::new(None, Ticket::NONE, IoState::default());
    for (doc, url) in [
        (
            Doc::Discovery,
            "http://10.1.2.3/.well-known/openid-configuration",
        ),
        (Doc::Jwks, "http://127.0.0.1:8443/keys"),
        (Doc::Jwks, "http://idp.example.com/keys"),
    ] {
        assert_eq!(
            io.get(doc, url),
            Poll::Ready(Err(format!(
                "request to {url} failed: URL scheme is not allowed"
            ))),
        );
        assert!(!plaintext_allowed(doc.need(), url), "{url}");
    }
    assert!(plaintext_allowed(NEED_TOKEN, "http://10.1.2.3/token"));
    assert!(!plaintext_allowed(NEED_TOKEN, "https://10.1.2.3/token"));
}

/// Holds `T` to wiping itself on drop: a compile-time check.
fn wipes<T: zeroize::ZeroizeOnDrop>(_: &T) {}

/// THE TOKEN REQUEST'S CREDENTIAL COPIES ARE WIPED (bank grade): the form the token exchange
#[test]
fn the_token_request_copies_wipe_on_drop() {
    let cfg: crate::OidcConfig = serde_json::from_str(
        r#"{"issuer":"https://i.test","audience":"a","jwks_url":"https://i.test/keys",
            "token_endpoint":"https://i.test/token"}"#,
    )
    .expect("a config");
    let m = crate::OidcModule::new(&cfg);
    let made = crate::script::ready(m.token_exchange(
        Some("code"),
        Some("https://busbar.test/cb"),
        Some("verifier"),
        None,
        std::time::Instant::now(),
        &mut crate::script::Idp::new(String::new()).at_once(Some(crate::script::ME)),
    ))
    .expect("configured")
    .expect("a token request");
    wipes(&made.form);
}

/// The SDK's form encoder writes byte for byte what the `url` crate's form serializer (the
#[test]
fn the_form_body_matches_the_url_form_serializer() {
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![],
        vec![("a", "")],
        vec![("grant_type", "authorization_code"), ("code", "a b&c")],
        vec![
            ("client_secret", "p@ss/w+rd=%?#~!'()*-._"),
            ("redirect_uri", "https://busbar.test/auth/token?x=1&y=2"),
            (
                "code_verifier",
                "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            ),
        ],
        vec![("ünï", "çødé 日本 \u{1F600}"), ("ctl", "\t\r\n\0\x7f")],
    ];
    for case in cases {
        let old = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(case.iter())
            .finish();
        let form = case
            .iter()
            .fold(FormBody::new(), |f, (n, v)| f.public(n, v));
        assert_eq!(crate::script::wire_text(&form), old, "pairs {case:?}");
    }
}

/// RED before the trust store: a `ca_cert_pem` was layered on the public roots for this plugin's
/// needs. It is retired: any value is refused by name with its code (BUSBAR-3415).
#[test]
fn a_plugin_ca_is_refused_by_name() {
    for pem in [
        "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        "",
    ] {
        let s = serde_json::json!({
            "issuer": "https://idp.corp.example/realms/r",
            "audience": "api://a",
            "ca_cert_pem": pem,
        });
        let e = crate::open::config(&s.to_string()).expect_err("refused");
        assert!(e.starts_with("settings.ca_cert_pem: BUSBAR-3415"), "{e}");
    }
}

#[test]
fn each_need_bounds_its_reply() {
    assert_eq!(reply_cap(NEED_TOKEN), 256 * 1024);
    assert_eq!(reply_cap(NEED_DISCOVERY), 1024 * 1024);
    assert_eq!(reply_cap(NEED_JWKS), 1024 * 1024);
}

#[test]
fn an_error_naming_a_url_drops_its_userinfo() {
    let url = "https://user:Zq7pw@idp.example/jwks";
    for said in [
        failed(url, "the connection was refused"),
        document(url, 404, Vec::new()).unwrap_err(),
        capped_for(NEED_JWKS, url, vec![0xff], 16).unwrap_err(),
        capped_for(NEED_JWKS, url, vec![b'x'; 32], 16).unwrap_err(),
    ] {
        assert!(!said.contains("Zq7pw") && !said.contains("user:"), "{said}");
        assert!(said.contains("https://idp.example/jwks"), "{said}");
    }
}

#[test]
fn displayed_urls_preserve_normal_text_and_scrub_before_escaping_controls() {
    for url in [
        "HTTPS://idp.example:443/a%2Fb?x=One%20Two#tail",
        "https://idp.example/café?tenant=日本",
    ] {
        assert_eq!(shown(url), url);
    }
    assert_eq!(
        shown("https://idp.example/keys\r\n\t\x1b\u{85}"),
        r"https://idp.example/keys\r\n\t\u{1b}\u{85}"
    );

    assert_eq!(
        shown("https://user:OidcFallbackPass@bad host/path\r\n\x1b"),
        r"https://bad host/path\r\n\u{1b}"
    );
    assert_eq!(
        shown("https://user:OidcPassCanary@idp.example/keys?set=1"),
        "https://idp.example/keys?set=1"
    );
}

#[test]
fn far_end_url_and_host_displays_use_the_existing_untrusted_bound() {
    let path = format!(
        "https://user:SecretBeforeCap@idp.example/{}",
        "x".repeat(4096)
    );
    let display = shown(&path);
    assert!(!display.contains("SecretBeforeCap"));
    assert!(display.ends_with('…'));
    assert!(display.len() < 100);
    let host = format!("{}\nHostCanary", "a".repeat(4096));
    let refusal = refusal(&host, "is refused");
    assert!(refusal.len() < 150);
    assert!(!refusal.contains("HostCanary"));
}

/// An op with an exchange in flight to one URL must carry it on before requesting another.
#[test]
fn an_op_is_busy_elsewhere_only_while_another_urls_exchange_is_in_flight() {
    let in_flight = url::Url::parse(URL).unwrap();
    let ticket = Ticket {
        slot: 1,
        generation: 1,
    };
    let state = IoState {
        current: Some((
            url_key(URL),
            Exchange::request(get_request(&in_flight)).expect("a GET exchange"),
        )),
        ..IoState::default()
    };
    let io = HostIo::new(None, ticket, state);
    assert!(io.busy_elsewhere("https://idp.example/other"));
    assert!(!io.busy_elsewhere(URL));

    let idle = HostIo::new(None, ticket, IoState::default());
    assert!(!idle.busy_elsewhere(URL));
    assert!(!idle.busy_elsewhere("https://idp.example/other"));
}

#[test]
fn an_unparseable_url_still_loses_its_userinfo_when_it_has_a_scheme() {
    for (url, shown_as) in [
        ("https://user:Zq7pw@[bad/jwks", "https://[bad/jwks"),
        (
            "https://user:Zq7pw@idp.example:notaport/x?a=b@c",
            "https://idp.example:notaport/x?a=b@c",
        ),
        ("https://[bad/no-userinfo", "https://[bad/no-userinfo"),
        ("no scheme here", "no scheme here"),
    ] {
        assert!(url::Url::parse(url).is_err(), "{url} must not parse");
        let said = shown(url);
        assert_eq!(said, shown_as);
        assert!(!said.contains("Zq7pw"), "{said}");
    }
}
