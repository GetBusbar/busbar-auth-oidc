// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::subject_digest::held_to_named;

#[test]
fn each_planned_module_needs_one_unambiguous_result() {
    let plan = ["one".to_owned()];
    let result = |name: &str, outcome: &str| json!({"testInfo": {"testName": name, "status": "FINISHED", "result": outcome}});
    let missing = judge(&plan, &[]).unwrap();
    assert_eq!(missing[0].status, "NO-EXPORT");
    assert_eq!(report(&missing)["passed"], 0);
    for other in ["FAILED", "PASSED"] {
        assert!(judge(&plan, &[result("one", "PASSED"), result("one", other)]).is_err());
    }
    assert!(judge(&plan, &[result("one", "PASSED"), result("extra", "PASSED")]).is_err());
    assert!(judge(&plan, &[json!({})]).is_err());
}

#[test]
fn only_one_matching_review_can_promote_the_refusal() {
    let plan = [SPEC_REFUSAL_MODULE.to_owned()];
    let url = "https://example.org/authorize?client_id=oidf-client-2&request_uri=urn:example";
    let mut doc = json!({
        "testInfo": {"testName": SPEC_REFUSAL_MODULE, "status": "FINISHED", "result": "REVIEW"},
        "results": [
            {"src": "WebRunner", "http": "request", "request_uri": url},
            {"src": "WebRunner", "http": "response", "response_status_code": 400,
             "response_content_type": "text/html", "response_content": "<code>invalid_request_uri</code>"},
            {"src": "WebRunner", "browser": "complete", "url": url, "response_status_code": 400}
        ]
    });
    for count in 0..=2 {
        if count > 0 {
            doc["results"].as_array_mut().unwrap().push(json!({
                "result": "REVIEW", "src": "ExpectInvalidRequestUriErrorPage"
            }));
        }
        let rows = judge(&plan, std::slice::from_ref(&doc)).unwrap();
        assert_eq!(rows[0].result, if count == 1 { "PASSED" } else { "REVIEW" });
    }
}

#[test]
fn reservations_are_distinct_and_only_bind_conflicts_retry() {
    let (a, first) = reserve_port().unwrap();
    let (b, second) = reserve_port().unwrap();
    assert_ne!(first, second);
    for port in [first, second] {
        assert!(TcpListener::bind(("127.0.0.1", port)).is_err());
    }
    drop((a, b));
    let mut attempts = 0;
    let result = retry_bind(|| {
        attempts += 1;
        match attempts {
            1 => Err("Address already in use (os error 98)".to_owned()),
            _ => Err::<(), _>("invalid configuration".to_owned()),
        }
    });
    assert_eq!(result.unwrap_err(), "invalid configuration");
    assert_eq!(attempts, 2);
}

#[test]
fn evidence_is_replaced_atomically_and_publication_errors_are_reported() {
    let dir = std::env::temp_dir().join(unique_name("oidf-test"));
    fresh_dir(&dir).unwrap();
    assert!(fresh_dir(&dir).is_err());
    let report = dir.join("report.json");
    publish(&report, "old").unwrap();
    publish(&report, "new").unwrap();
    assert_eq!(fs::read_to_string(&report).unwrap(), "new");
    let verdict = dir.join("verdict.json");
    fresh_dir(&verdict).unwrap();
    assert!(publish(&verdict, "pass").is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn diagnostics_keep_the_suffix_of_a_non_utf8_log() {
    let dir = std::env::temp_dir().join(unique_name("oidf-test"));
    fresh_dir(&dir).unwrap();
    let log = dir.join("log");
    let mut bytes = vec![b'a'; 8000];
    bytes.extend_from_slice(b"\xffend");
    write(&log, bytes).unwrap();
    assert_eq!(tail(&log), format!("{}�end", "a".repeat(3996)));
    fs::remove_dir_all(dir).unwrap();
}

/// The suite's record of the refusal as the RFCs describe it: request, response, browser end, REVIEW.
fn refused_doc() -> Value {
    let url = "https://example.org/authorize?client_id=oidf-client-2&request_uri=urn:example";
    json!({
        "testInfo": {"testName": SPEC_REFUSAL_MODULE, "status": "FINISHED", "result": "REVIEW"},
        "results": [
            {"src": "WebRunner", "http": "request", "request_uri": url, "time": 10},
            {"src": "WebRunner", "http": "response", "response_status_code": 400,
             "response_content_type": "text/html;charset=utf-8", "response_headers": {"date": "now"},
             "response_content": "<code>invalid_request_uri</code>"},
            {"src": "WebRunner", "browser": "complete", "url": url, "response_status_code": 400},
            {"src": "ExpectInvalidRequestUriErrorPage", "result": "REVIEW"},
            {"msg": "Incoming HTTP request to /test/a/busbar-oidf/callback", "time": 9}
        ]
    })
}

#[test]
fn a_refusal_that_differs_in_any_captured_fact_is_not_promoted() {
    type Change = fn(&mut Value);
    spec_refusal(&refused_doc()).unwrap();
    let changes: [(&str, Change); 17] = [
        ("besides the refusal", |r| {
            r[4] = json!({"src": "Other", "result": "FAILURE"});
        }),
        ("besides the refusal", |r| {
            r[4] = json!({"src": "Other", "result": "WARNING"});
        }),
        ("besides the refusal", |r| {
            r[4] = json!({"src": "Other", "result": "SKIPPED"});
        }),
        ("besides the refusal", |r| {
            r[4] = json!({"src": "Other", "result": "INTERRUPTED"});
        }),
        ("no browser request", |r| {
            r[0]["request_uri"] =
                json!("https://example.org/authorize?client_id=oidf-client-1&request_uri=urn:x");
        }),
        ("no browser request", |r| {
            r[0]["request_uri"] =
                json!("https://example.org/authorize?client_id=oidf-client-22&request_uri=urn:x");
        }),
        ("no browser request", |r| {
            r[0]["request_uri"] = json!("https://example.org/authorize?client_id=oidf-client-2");
        }),
        ("no browser response", |r| r[1]["http"] = json!("other")),
        ("not HTTP 400", |r| {
            r[1]["response_status_code"] = json!(302);
        }),
        ("not an HTML error page", |r| {
            r[1]["response_content_type"] = json!("application/json");
        }),
        ("does not name invalid_request_uri", |r| {
            r[1]["response_content"] = json!("<code>access_denied</code>");
        }),
        ("carries a location header", |r| {
            r[1]["response_headers"] = json!({"LoCation": "https://rp.example/"});
        }),
        ("did not complete", |r| {
            r[2]["url"] = json!("https://rp.example/");
        }),
        ("did not complete", |r| {
            r[2]["response_status_code"] = json!(200);
        }),
        ("did not complete", |r| r[2]["browser"] = json!("started")),
        ("callback was reached", |r| r[4]["time"] = json!(11)),
        ("callback was reached", |r| {
            r[4] = json!({"msg": "Incoming HTTP request to /test/a/busbar-oidf/callback"});
        }),
    ];
    for (reason, change) in changes {
        let mut doc = refused_doc();
        change(&mut doc["results"]);
        let why = spec_refusal(&doc).expect_err(reason);
        assert!(why.contains(reason), "{reason}: {why}");
        let rows = judge(&[SPEC_REFUSAL_MODULE.to_owned()], &[doc]).unwrap();
        assert_eq!(rows[0].result, "REVIEW", "{reason}");
    }
}

#[test]
fn child_clears_inherited_environment_and_keeps_only_allowlist() {
    let cmd = child("true");
    let envs: Vec<(&std::ffi::OsStr, Option<&std::ffi::OsStr>)> = cmd.get_envs().collect();
    for (k, _) in &envs {
        let name = k.to_string_lossy();
        assert!(
            CHILD_ENV.contains(&name.as_ref()) || name == "TMPDIR",
            "unexpected env var passed to child: {name}"
        );
    }
}

#[test]
fn held_to_named_rejects_mismatched_and_accepts_matching_digest() {
    let dir = std::env::temp_dir().join(unique_name("oidf-digest"));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("subject.bin");
    fs::write(&file, b"busbar-digest-test").unwrap();
    let digest = sha256_file(&file).unwrap();
    assert_eq!(digest.len(), 64);

    assert!(held_to_named("SUBJECT_SHA256", Some(&digest), &digest).is_ok());
    let bad = "0".repeat(64);
    assert_ne!(digest, bad);
    assert!(
        held_to_named("SUBJECT_SHA256", Some(&bad), &digest).is_err(),
        "mismatched digest must fail"
    );
    assert!(
        held_to_named("SUBJECT_SHA256", None, &digest).is_err(),
        "missing expected digest must fail"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn planned_modules_reads_every_list_and_refuses_a_truncated_one() {
    let log =
        "starting\nplan one: 2 modules to test:\n[1:2] first-module\n  [2:2] second-module \n\
               running\n1 modules to test:\n[1] third-module\n[9:9] not-listed\n";
    assert_eq!(
        planned_modules(log).unwrap(),
        ["first-module", "second-module", "third-module"]
    );
    let short = planned_modules("2 modules to test:\n[1:2] first-module\n").unwrap_err();
    assert!(short.contains("listed 1 modules"), "{short}");
    let broken = planned_modules("2 modules to test:\n[1:2] first-module\nTraceback\n[2:2] late\n");
    assert!(broken.is_err());
    for none in ["", "[1:2] first-module\n", "many modules to test:\n"] {
        assert!(planned_modules(none).is_err(), "{none:?}");
    }
}

#[test]
fn a_listed_module_has_a_numeric_index_and_a_name() {
    for line in ["[3:14] a-module", "[3] a-module", "INFO [3:14]  a-module "] {
        assert_eq!(listed_module(line).as_deref(), Some("a-module"), "{line}");
    }
    for line in [
        "a-module",
        "[3:14]a-module",
        "[3:14] ",
        "[3:] a-module",
        "[] a-module",
        "[x:14] a-module",
    ] {
        assert_eq!(listed_module(line), None, "{line}");
    }
}

#[test]
fn names_taken_at_the_same_instant_are_distinct() {
    let taken = || -> Vec<String> { (0..1000).map(|_| unique_name("oidf-test")).collect() };
    let names: Vec<String> = std::thread::scope(|scope| {
        let takers: Vec<_> = (0..8).map(|_| scope.spawn(taken)).collect();
        takers.into_iter().flat_map(|t| t.join().unwrap()).collect()
    });
    let distinct: std::collections::BTreeSet<&String> = names.iter().collect();
    assert_eq!((names.len(), distinct.len()), (8000, 8000));
}
