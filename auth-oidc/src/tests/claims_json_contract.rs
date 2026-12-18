// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn actual_judge_retains_audience_subject_and_group_selection_rules() {
    let base = format!(r#""iss":"{ISSUER}","exp":1900000000"#);
    for (tail, subject, groups, unreadable) in [
        (
            r#""aud":"api://busbar","sub":"s","groups":["a",7,"b"]"#,
            "s",
            vec!["a", "b"],
            true,
        ),
        (
            r#""aud":["other","api://busbar"],"oid":" ","sub":"s","groups":null"#,
            "s",
            vec![],
            true,
        ),
        (
            r#""aud":"api://busbar","oid":"o","sub":"s","groups":"solo""#,
            "s",
            vec!["solo"],
            false,
        ),
        (
            r#""aud":"api://busbar","sub":"s","groups":[],"groups":["later"]"#,
            "s",
            vec!["later"],
            false,
        ),
        (
            r#""aud":"api://busbar","sub":"s","_claim_names":false"#,
            "s",
            vec![],
            false,
        ),
        (
            r#""aud":"api://busbar","sub":"s","_claim_names":{},"_claim_sources":null"#,
            "s",
            vec![],
            false,
        ),
    ] {
        let payload = format!("{{{base},{tail}}}");
        let result = judged(&jwt(HEADER, &payload, GOOD_SIG)).unwrap();
        let Verdict::Identity(identity) = result else {
            panic!("accepted claim shape refused");
        };
        assert!(identity.subject.ends_with(&format!(":{subject}")));
        assert_eq!(identity.groups, groups);
        assert_eq!(identity.unreadable_groups, unreadable);
    }
    for tail in [
        r#""aud":"api://busbar","aud":null,"sub":"s""#,
        r#""aud":["api://busbar",7],"sub":"s""#,
        r#""aud":"api://busbar","sub":"earlier","sub":" ""#,
        r#""aud":"api://busbar","sub":"s","_claim_names":{"groups":null}"#,
    ] {
        assert_eq!(
            rejected_code(judged(&jwt(
                HEADER,
                &format!("{{{base},{tail}}}"),
                GOOD_SIG
            ))),
            Deny::BadCredential
        );
    }
    let oid_oidc = plugin(r#","subject_claim":"oid""#);
    let Verdict::Identity(oid_identity) = judge(
        &Host::new(),
        Some(&keys()),
        &oid_oidc.verifier,
        &jwt(
            HEADER,
            &format!(r#"{{{base},"aud":"api://busbar","oid":"o","sub":"s","groups":"solo"}}"#),
            GOOD_SIG,
        ),
        NOW,
    )
    .unwrap() else {
        panic!("oid-pinned claim shape refused");
    };
    assert!(oid_identity.subject.ends_with(":o"));
    assert_eq!(oid_identity.groups, ["solo"]);
    assert!(!oid_identity.unreadable_groups);
    assert_eq!(
        rejected_code(judge(
            &Host::new(),
            Some(&keys()),
            &oid_oidc.verifier,
            &jwt(
                HEADER,
                &format!(
                    r#"{{{base},"aud":["other","api://busbar"],"oid":" ","sub":"s","groups":null}}"#
                ),
                GOOD_SIG,
            ),
            NOW,
        )),
        Deny::BadCredential
    );
}

/// The ID-token rules login COMPLETE applies (numeric `iat`, `azp` naming the client, `aud` naming only it), through
/// the production `Fields` reader as `judge` runs them in login, not only through the test `sonic_rs::Value` impl.
#[test]
fn id_token_rules_hold_through_the_production_claims_reader() {
    let login = Verifier::for_id_token(ISSUER, AUDIENCE, "groups");
    let judged_id = |tail: &str| {
        let payload = format!(r#"{{"iss":"{ISSUER}","sub":"s","exp":1900000000,{tail}}}"#);
        judge(
            &Host::new(),
            Some(&keys()),
            &login,
            &jwt(HEADER, &payload, GOOD_SIG),
            NOW,
        )
    };
    for tail in [
        r#""aud":"api://busbar","iat":1799999999"#,
        r#""aud":"api://busbar","iat":1.5"#,
        r#""aud":["api://busbar"],"iat":1"#,
        r#""aud":"api://busbar","azp":"api://busbar","iat":1"#,
    ] {
        assert!(
            matches!(judged_id(tail), Ok(Verdict::Identity(_))),
            "{tail}"
        );
    }
    for tail in [
        r#""aud":"api://busbar""#,
        r#""aud":"api://busbar","iat":"1799999999""#,
        r#""aud":"api://busbar","iat":null"#,
        r#""aud":"api://busbar","iat":true"#,
        r#""aud":"api://busbar","azp":"other","iat":1"#,
        r#""aud":"api://busbar","azp":null,"iat":1"#,
        r#""aud":["api://busbar","other"],"iat":1"#,
        r#""aud":["api://busbar","other"],"azp":"api://busbar","iat":1"#,
    ] {
        assert_eq!(
            rejected_code(judged_id(tail)),
            Deny::BadCredential,
            "{tail}"
        );
    }
}
