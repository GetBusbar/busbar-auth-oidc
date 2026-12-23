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
