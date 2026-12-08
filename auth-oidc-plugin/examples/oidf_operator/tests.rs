// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn only_a_loopback_peer_is_loopback() {
    for peer in [
        "127.0.0.1",
        "127.0.0.1:5000",
        "127.8.9.1:1",
        "::1",
        "[::1]",
        "[::1]:5000",
    ] {
        assert!(loopback(peer), "{peer}");
    }
    for peer in [
        "",
        ":5000",
        "localhost:5000",
        "127.0.0.1:http",
        "192.0.2.7",
        "192.0.2.7:5000",
        "::1:5000",
        "2001:db8::1",
        "[2001:db8::1]:5000",
        "[]:5000",
    ] {
        assert!(!loopback(peer), "{peer}");
    }
}

#[test]
fn only_the_consent_path_from_loopback_is_admitted() {
    assert!(admits(CONSENT_PATH, "[::1]:5000"));
    assert!(!admits(CONSENT_PATH, "192.0.2.7:5000"));
    for path in [
        "",
        "/",
        "/oauth/token",
        "/oauth/consent/",
        "/oauth/consent2",
    ] {
        assert!(!admits(path, "127.0.0.1:5000"), "{path}");
    }
}

#[derive(Debug, PartialEq, Eq)]
struct RecordedAdmit {
    subject: String,
    group: String,
    cache_s: u64,
}

struct RecordingOut;

impl VerifyOut for RecordingOut {
    type Done = RecordedAdmit;

    fn admit(self, subject: &str, group: &str, cache_s: u64) -> Result<Self::Done, Fail> {
        Ok(RecordedAdmit {
            subject: subject.to_owned(),
            group: group.to_owned(),
            cache_s,
        })
    }
}

#[test]
fn verify_admits_loopback_consent_with_operator_group_and_no_cache() {
    let admitted = verify_request(CONSENT_PATH, "127.0.0.1:4321", RecordingOut).unwrap();
    assert_eq!(
        admitted,
        RecordedAdmit {
            subject: OPERATOR.to_owned(),
            group: "operator".to_owned(),
            cache_s: 0,
        }
    );

    let denied = verify_request("/other", "127.0.0.1:4321", RecordingOut).unwrap_err();
    assert_eq!(
        denied.code(),
        busbar_plugin_sdk::typed::Fail::from(Deny::NotMine).code()
    );

    let remote = verify_request(CONSENT_PATH, "192.0.2.7:4321", RecordingOut).unwrap_err();
    assert_eq!(
        remote.code(),
        busbar_plugin_sdk::typed::Fail::from(Deny::NotMine).code()
    );
}
