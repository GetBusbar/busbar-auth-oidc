// SPDX-License-Identifier: Apache-2.0

/// The runner creates each signed bearer from a named case specification at test time.
/// Keep all of the plugin's signed authentication requests on that path.
#[test]
fn conformance_requests_use_runtime_bearers() {
    let cases = include_str!("../../testing/conformance/cases.toml");
    let mut count = 0;
    for line in cases
        .lines()
        .filter(|line| line.trim_start().starts_with("headers ="))
    {
        for bearer in line.split("\"Bearer ").skip(1) {
            let (value, _) = bearer.split_once('"').expect("end of bearer header");
            if value == "not-a-jwt" {
                // This rejection case deliberately sends a malformed bearer.
                continue;
            }
            assert!(
                value.starts_with("{jwt:") && value.ends_with('}'),
                "a conformance bearer must refer to a runtime JWT specification"
            );
            count += 1;
        }
    }
    assert!(count > 0, "the OIDC suite must send signed requests");
}
