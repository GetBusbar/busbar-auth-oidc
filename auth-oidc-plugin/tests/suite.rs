// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `oidc` plugin through the SDK's auth suite and `migrate` suite (IF section 14), on the safe test host: the
//! generic cases (describe, open, close, the entry guard, zeroize) plus these verify cases, on the plugin's own
//! `PLUGIN` and, in CI, its release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! The tokens below are real RS256 JWTs signed by a throwaway key whose public half is the JWKS `JWKS_BODY`
//! serves; the private key was never kept. Every token's `exp` is 1_900_000_000 (or 1_700_000_000 for the expired
//! one) against the request's `now_s` of 1_800_000_000. The login, the discovery and the claim rules are held by
//! the unit tests in `auth-oidc/src/tests.rs`, over a scripted host: the suite has no login case type.

use busbar_auth_oidc::PLUGIN;
use busbar_plugin_abi::auth::{BAD_CREDENTIAL, EXPIRED};
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::need::{egress, need_flag};
use busbar_plugin_abi::types::{Bytes, Pair, Str};
use busbar_plugin_test::suites::{self, AuthCase, AuthIn, Expect, MigrateExpect};
use busbar_plugin_test::FakeNeeds;

const SETTINGS: &[u8] =
    br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys"}"#;
const ROLE_SETTINGS: &[u8] =
    br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys","role_claim":"roles"}"#;

/// The provider's key set: one RSA signing key, `k1`.
const JWKS_BODY: &[u8] = br#"{"keys":[{"kty":"RSA","kid":"k1","use":"sig","alg":"RS256","n":"v72sK3W5cn0JMv7fC9zkYnpJqUC8x3ENI31MaTkPXlXR7GLY7Tj6x-uHap1CPFOGNzHL1UUJNBTE7p2ubi-L0Ot8Tut_3o6KxCFppXFdua8bz8GK85y9LsJB9BCw7ZRDN_1IJTEzxVGy4HunOFmuuguXUhzVzb1DfICcMsxVwLWaqxD11OTwvQHc3OeqBTGoh6oL8Xf-5-8iPHsU8N_vAnSqUAi7WtUiU_y8Py-hVmu3U7gHtXaBtJCS3dV3qaCWnXHrLpEydp4eZkfEHU-_FBJmlXot_Oi-E-rRcztQECcCvvhGNloZv1sAneBuhN-RxGcXlYAUcMUMbhrT_nXpPw","e":"AQAB"}]}"#;

/// `oidc-v2:` + base64url(issuer) + `:` + the subject.
const GOOD_SUBJECT: &str = "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:user-1";
const ROLES_SUBJECT: &str = "oidc-v2:aHR0cHM6Ly9pZHAuZXhhbXBsZS5jb20:oid-9";

const GOOD: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaTovL2J1c2JhciIsInN1YiI6InVzZXItMSIsIm5hbWUiOiJBZGEiLCJncm91cHMiOlsiZzEiLCJnMiJdLCJleHAiOjE5MDAwMDAwMDB9.XwRfzEYieuorMrw0JIFna7NjbFmULsZk6WbpN4oMCAIBLnZTts92VnuokenqdlFGILHZDp-8Y_r3mLNP2ODujfkKR-4hvUTiHCyb9-vGC9bECe98tsUAGp8RwariehZvgg_DJI3rYEzoPTGsjGW0nE4QKUy8gROXcJDniin2RACf_OGPx7CLDUWtWMW6f9xPPKfVNUXYK4Wpn5hzSLVCNgA04VzM6EkhNoFQYBT9c0n3CuSBaY39koP6AqWpogqveIbA7ZGFKj37W2pusuWWZk_renT56yDgIeEO3kcvtCA8Z4HP0m4XZl4QmuGOcLCjpGUD2k-f6GwIqjj6IOODMQ";
const ROLES: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6WyJhcGk6Ly9idXNiYXIiLCJvdGhlciJdLCJvaWQiOiJvaWQtOSIsInN1YiI6InMiLCJyb2xlcyI6WyJhZG1pbiJdLCJleHAiOjE5MDAwMDAwMDB9.b-0Mrujep5U1pb7pXrwnITE0mBb3ZLKf4tKwKNw1S3mkRBuQFE8MDainmTS-OMxGbsUYhxtg212kzTBmyivu2MyqafC5ZOmKKaln1X6AXnCB8q7dubA9k3rwNLgleFvOr2kyztUuRJqniQlT1epva2eDQb5Prv4FIQ31uUd9DbSe8hIgEqbX6ABrygxUnxwnAqFJyoHNyv7n0iwryzfTSRYtAau_CEPoTLy9mYM0pF2N5XMamBAZMso_vuHSKHLDbAhjHnbJLZtx0sol7HYZaeWILcURGyspmajon64upav6mj4hOW3KNkSZdTqWUbTrZt22eKnkp8RfJPp4qzwfRw";
const WRONG_AUD: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaTovL2Vsc2V3aGVyZSIsInN1YiI6InUiLCJleHAiOjE5MDAwMDAwMDB9.ctpwLCMhZEYbgPYmscN2Npo9L4BdueAflwI16OrLnbSc-zS51URPitiKHlVBkjrC0Z89Nz4RKw_ZPNikkiDOa0yNVNWufHYiSg2qLe3ZIftPW_SQHH4qI-SsMyjFxOJwnVmAH3Vn2zC-Znleo9ysNgM4iZ3AEIYUvYbzTS3fK_o4LMDDgL1YykIoOwps71nY7LiB-8Hjga2LUC6rUGNIgEB-D9SvQuJW22DpCn_c5Tq5MLa3kuZNsSCP_s2Bl9sxwwAeBf1iW0Tf9L00hBHZg9aasV-JIPgUnv7arMhOMYk69-I4gclj53FDqGzMAFjXvf-89UgQqhRVIUhUIcLkkA";
const EXPIRED_TOKEN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaTovL2J1c2JhciIsInN1YiI6InUiLCJleHAiOjE3MDAwMDAwMDB9.d06_gQMcjZctH0COOFKxEL9QNYBPB24EuaT8ZMZFYaiu-K_Wg9HJpVoQzBYNFL-fOCZgq0JslTGR6RyrTm-1LxAkSDcFMRYZCZAJFoqWzTH2fNm4xdQnZj-FP4NtC2NWRbkUO9UUDOK-NyuaLroq-HtxOHgav3nW0MkBgjlALyzvfQsQ-JsAhDYF5_hJ13spPuse1qXjqqMcK0cQ6Xc_asS3vmqXGd0fRwPBWoHkPHdDtCTzFQPhZ2SomqeoDeWGL8ViI2PeaJE37vyz3Kdy8ww71ZgyR43laxS3XIsbUyswgaMEyZ4-_LUyp9ZvFdC6MPkzPkIgpwdZcAv9n0oJZw";
const FOREIGN: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL290aGVyLmV4YW1wbGUuY29tIiwiYXVkIjoiYXBpOi8vYnVzYmFyIiwic3ViIjoidSIsImV4cCI6MTkwMDAwMDAwMH0.D2iK5M2VSYwUkBsHKj0nO9EQRYVcwLkWbscz222mNVbTPw78XtuW_Wr9dYL4udu4_o2qYE6TmJZIc6Vd1GmztM_vcw3eBWwLkczf3cBKMKhVnjMz9ABJSZ9RfwBT8yNQsZUglfNT9O5iIahJabmHTzc_uX3wxycjpjDrOMu7_YQffDIL-S2TuZeZY1QVEKKAroUBjsykNR5VnjaHC0thRgfphSk1hJAs5faLiASc7hwiZRgre_uV2tmDRDg9uFZyjhN3vOGNd8UZCD0Bm9kQOGeh9jwtriMYHAlEdtQzd6yW-p5qmT-c9CKoAl2smmJqNDBNsqWng-EGWKIYkBN1mA";
const UNKNOWN_KID: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6Ims5In0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaTovL2J1c2JhciIsInN1YiI6InVzZXItMSIsIm5hbWUiOiJBZGEiLCJncm91cHMiOlsiZzEiLCJnMiJdLCJleHAiOjE5MDAwMDAwMDB9.rURHjQqOD-RTp6G7O5kNfms0JTMcb59st2E9mOmulEpEp3iygDllGOHZhecitWNOhDycAYOejQq6robyF69rwsOU144EgCZFNMb6m9UCvYa0gxrFXfxQ5zfuiOZHdSVxB1_Gcfx0o5kKS-VG8vAfJNu7Dqo5M90eUuIRDzhegYZlRnMeWpPRAjv2zE1AukKRAJe5a1Z3jdFQkY4R2meUdI4sGtHVnkOOV2A_KbwwOT3c-xZibeuaTlM1dz0OBrV6YbjZbbwPv3oF28ZXeP1MWAlxcpsQ_-T9C9wYEUsRR1STvHMi4M-z_kU_mCON-6JUN-Akrp3gOocCBm51qr2xXQ";
const FORGED: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6ImFwaTovL2J1c2JhciIsInN1YiI6InVzZXItMSIsIm5hbWUiOiJBZGEiLCJncm91cHMiOlsiZzEiLCJnMiJdLCJleHAiOjE5MDAwMDAwMDB9.WveTkrbKOJnjvNdRxc1YF7-b48CQpUsFO86iiKHsU9nGFqgK1ysUF1zo6Rg7njqDjnt1YfawyqUCpTZXRMMrc83cJpCNOosDQ8O1y6zCi36PKHfckyVk76SLOROXD8vHQIy_qx3E10kpTHhXQnHU8wV4t9BaarY8bRSt-1Rg14G2rNTALJN_kavjN8V3PHTt2lvynhAixNLMjgbDETef4XwXCBoMQPUeyDGNDypVEA88o3hZg7MOJakQ8FyhpsD5lubk8_Gp5aBub7Jc3SRCvBwyU1Xjdpc6xLZSJ1Ol1wdlQpDpGjX0Oub86VCHCunUKmMnyiMumP3vuLsVo1TvzA";

/// The provider's discovery document, which the settings above leave the login endpoints to.
const DISCOVERY_BODY: &[u8] = br#"{"issuer":"https://idp.example.com","jwks_uri":"https://idp.example.com/keys","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"https://idp.example.com/token"}"#;

/// The provider's documents, served once per `open` the suite makes (the suite opens the plugin more than once).
fn needs() -> FakeNeeds {
    let mut needs = FakeNeeds::new();
    for _ in 0..4 {
        needs.fetch(
            "GET",
            "https://idp.example.com/.well-known/openid-configuration",
            200,
            &[],
            DISCOVERY_BODY,
        );
        needs.fetch("GET", "https://idp.example.com/keys", 200, &[], JWKS_BODY);
    }
    needs
}

fn line<'a>(name: &'a str, value: &'a str) -> Pair<'a> {
    Pair {
        name: Str::new(name),
        value: Bytes::new(value.as_bytes()),
    }
}

fn case<'a>(lines: &'a [Pair<'a>], expect: Expect<'a>) -> AuthCase<'a> {
    AuthCase {
        req: AuthIn {
            method: "GET",
            path: "/x",
            query: "",
            authority: "gateway.example",
            headers: lines,
            peer: "203.0.113.9:4000",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1_800_000_000,
        },
        expect,
    }
}

#[test]
fn bearer_tokens_are_judged_against_the_providers_keys() {
    let values: Vec<String> = [GOOD, WRONG_AUD, EXPIRED_TOKEN, FOREIGN, UNKNOWN_KID, FORGED]
        .iter()
        .map(|token| format!("Bearer {token}"))
        .collect();
    let good = [line("authorization", &values[0])];
    let wrong_aud = [line("authorization", &values[1])];
    let expired = [line("authorization", &values[2])];
    let foreign = [line("authorization", &values[3])];
    let unknown_kid = [line("authorization", &values[4])];
    let forged = [line("authorization", &values[5])];
    let opaque = [line("authorization", "Bearer not-a-jwt")];
    let basic = [line("authorization", "Basic dXNlcjpwYXNz")];
    // Two Bearer lines are refused, never guessed at; a bare `Bearer` word beside one is no second Bearer.
    let two = [
        line("authorization", &values[0]),
        line("authorization", &values[3]),
    ];
    let bare_beside = [
        line("authorization", &values[0]),
        line("authorization", "Bearer"),
    ];
    let cases = [
        case(&good, Expect::Subject(GOOD_SUBJECT)),
        case(&wrong_aud, Expect::Rejected(BAD_CREDENTIAL)),
        case(&expired, Expect::Rejected(EXPIRED)),
        case(&forged, Expect::Rejected(BAD_CREDENTIAL)),
        case(&unknown_kid, Expect::KeysStale),
        case(&foreign, Expect::NotMine),
        case(&opaque, Expect::NotMine),
        case(&basic, Expect::NotMine),
        case(&[], Expect::NotMine),
        case(&two, Expect::Rejected(BAD_CREDENTIAL)),
        case(&bare_beside, Expect::Subject(GOOD_SUBJECT)),
    ];
    suites::auth(&PLUGIN, SETTINGS, needs(), &cases);
}

#[test]
fn a_bearer_with_roles_and_an_aud_array_containing_the_audience_is_accepted() {
    let value = format!("Bearer {ROLES}");
    let roles = [line("authorization", &value)];
    suites::auth(
        &PLUGIN,
        ROLE_SETTINGS,
        needs(),
        &[case(&roles, Expect::Subject(ROLES_SUBJECT))],
    );
}

/// The retired `jwks_min_refetch_secs` (core's `auth.unknown_key_refresh_s` rate-limits the refetch now) is
/// dropped on `open` and the canonical settings handed back; a current bag is a fixed point.
#[test]
fn the_retired_refetch_setting_is_dropped_and_handed_back() {
    suites::migrate(
        &PLUGIN,
        br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_url":"https://idp.example.com/keys","jwks_min_refetch_secs":60}"#,
        needs(),
        MigrateExpect::Settled {
            config: Some(SETTINGS),
            core_cfg: &[],
        },
    );
}

#[test]
fn the_canonical_settings_are_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        SETTINGS,
        needs(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// Settings in no shape this plugin takes are refused `R_CONFIG`.
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &br#"{"audience":"api://busbar"}"#[..],
        br#"{"issuer":"https://idp.example.com"}"#,
        br#"{"issuer":" ","audience":"a"}"#,
        br#"{"issuer":"https://idp.example.com","audience":"a","jwks_ttl_secs":"soon"}"#,
        br#"{"issuer":"https://idp.example.com","audience":"a","surprise":1}"#,
        br#"[1]"#,
        b"null",
    ] {
        suites::migrate(&PLUGIN, bag, needs(), MigrateExpect::Refused(R_CONFIG));
    }
}

/// The number of the auth describe item `D_CRED_HEADER`, retired in E01 phase 2 for `D_CARRIER`
/// (docs/plugin-interface-1.6-growth.md, "Retired in phase 2 (auth)"); the number stays reserved, the name leaves.
const RETIRED_D_CRED_HEADER: u16 = 0x0180;

/// E01 (1.6 names): the image states its credential carriers as `D_CARRIER` only, never the retired
/// `D_CRED_HEADER`. The loader reads the carriers' header fields as the instance's cred headers, so core's strip
/// set and verdict cache key are unchanged.
#[test]
fn the_image_states_its_carriers_as_d_carrier_only() {
    let harness = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, needs())
        .expect("the image is admitted");
    let port = harness
        .open_auth("oidc", SETTINGS)
        .unwrap_or_else(|e| panic!("open refused the settings: {e:?}"));
    let stated: Vec<(String, String, Option<String>, bool)> = port
        .carriers()
        .iter()
        .map(|c| {
            (
                format!("{:?}", c.place),
                c.field.to_string(),
                c.scheme.as_deref().map(str::to_owned),
                c.proof,
            )
        })
        .collect();
    let expected: &[(&str, Option<&str>)] = &[("authorization", Some("Bearer"))];
    assert_eq!(
        stated,
        expected
            .iter()
            .map(|(field, scheme)| (
                "Header".to_owned(),
                (*field).to_owned(),
                scheme.map(str::to_owned),
                false
            ))
            .collect::<Vec<_>>(),
        "D_CARRIER: one header carrier per credential line, no proof flag"
    );
    // The cred headers come from the D_CARRIER fields alone.
    let cred: Vec<&str> = port.cred_headers().iter().map(|h| &**h).collect();
    assert_eq!(
        cred,
        expected.iter().map(|(field, _)| *field).collect::<Vec<_>>(),
        "the cred headers are exactly the carrier fields, once each"
    );
    let described = harness
        .registry()
        .described(harness.identity())
        .expect("the admitted image's describe");
    assert!(
        described
            .items
            .iter()
            .all(|(tag, _)| *tag != RETIRED_D_CRED_HEADER),
        "the describe states no retired D_CRED_HEADER item"
    );
}

/// The ENDPOINTs `check` declares for `settings`: each one's destination and egress class, in order.
fn declared_by_check(settings: &str) -> Vec<(String, u32)> {
    let harness = busbar_plugin_test::suites::harness::Harness::admit(&PLUGIN, needs())
        .expect("the image is admitted");
    harness
        .check("oidc", settings.as_bytes())
        .unwrap_or_else(|e| panic!("check refused the settings: {e:?}"));
    harness
        .declared()
        .iter()
        .map(|ep| {
            (
                ep.dest.to_string(),
                (ep.flags >> need_flag::EGRESS_SHIFT) & 0xF,
            )
        })
        .collect()
}

/// `check` declares the discovery document while an endpoint is left to it, the key set and the token endpoint when
/// named, each an origin the operator wrote at a declared `fetch` position, so each in the operator-infrastructure
/// class (G4-PRIVATE-IDP), with or without an operator CA; core admits each only because the operator wrote it.
#[test]
fn check_declares_the_fetches_the_settings_call_for() {
    let discovery = "https://idp.example.com/.well-known/openid-configuration".to_owned();
    let (jwks, token) = (
        "https://idp.example.com/keys".to_owned(),
        "https://idp.example.com/token".to_owned(),
    );
    let head = r#""issuer":"https://idp.example.com","audience":"api://busbar""#;
    // An omitted endpoint: the discovery document alone.
    assert_eq!(
        declared_by_check(&format!("{{{head}}}")),
        [(discovery.clone(), egress::OPERATOR_INFRASTRUCTURE)]
    );
    // Everything named: no discovery; the key set and the token call.
    assert_eq!(
        declared_by_check(&format!(
            r#"{{{head},"jwks_url":"{jwks}","authorization_endpoint":"https://idp.example.com/authorize","token_endpoint":"{token}"}}"#
        )),
        [
            (jwks.clone(), egress::OPERATOR_INFRASTRUCTURE),
            (token.clone(), egress::OPERATOR_INFRASTRUCTURE)
        ]
    );
    // An operator CA changes the trust, not the declared class.
    let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert_eq!(
        declared_by_check(&format!(
            r#"{{{head},"ca_cert_pem":"{}","jwks_url":"{jwks}","token_endpoint":"{token}"}}"#,
            pem.replace('\n', "\\n")
        )),
        [
            (discovery, egress::OPERATOR_INFRASTRUCTURE),
            (jwks, egress::OPERATOR_INFRASTRUCTURE),
            (token, egress::OPERATOR_INFRASTRUCTURE)
        ]
    );
}

/// INTERFACE-MOVE row 26 (designer 2A-move R7), through the real `Open::settled` and the production loader: an
/// issuer-only open over an older settings shape answers its converted bag (CONFIG) and then the discovered
/// authorization endpoint. Core admits the statement only as the answer's last record (anything after it is a
/// fault), so the open, the settled bag and the pinned origin arriving together show the order.
#[test]
fn an_issuer_only_open_states_its_authorization_endpoint_as_the_last_record() {
    use busbar_plugin_test::suites::harness::Harness;
    const ISSUER_ONLY_OLDER: &[u8] =
        br#"{"issuer":"https://idp.example.com","audience":"api://busbar","jwks_min_refetch_secs":60}"#;
    let harness = Harness::admit(&PLUGIN, needs()).expect("the image admits");
    let registry = harness.registry();
    let prepared = registry
        .reserve(&harness.spec("oidc", ISSUER_ONLY_OLDER))
        .expect("reserved");
    let opening = harness
        .block_on(registry.open_auth_reserved_with_metadata(
            prepared,
            &harness.needs_arc(),
            &harness.refs_arc(),
        ))
        .expect("the issuer-only open opens");
    assert_eq!(
        opening.authorization.stated.as_deref(),
        Some("https://idp.example.com"),
        "the discovered endpoint's origin is pinned"
    );
    assert!(
        harness.settled("oidc").is_some(),
        "the converted bag was answered before the statement"
    );
}
