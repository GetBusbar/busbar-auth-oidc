// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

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
