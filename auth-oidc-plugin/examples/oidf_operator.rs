// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Rig-only (never shipped) `admin_auth` stand-in for the OIDF FAPI 2.0 conformance suite.
//! Admits only loopback requests to `/oauth/consent` so the suite's HtmlUnit browser can submit
//! consent without an admin bearer; all other paths and peers return `NotMine`.

use busbar_plugin_sdk::typed::auth::{Answer, Auth, Deny, Facts, Methods, Now, Request, Verdict};
use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

#[cfg(test)]
#[path = "oidf_operator/tests.rs"]
mod tests;

const CONSENT_PATH: &str = "/oauth/consent";
const OPERATOR: &str = "oidf-rig-operator";
const SCHEMA: &str = r#"{"type":"object","additionalProperties":false}"#;

#[derive(Debug)]
pub struct OidfOperator;

impl Plugin for OidfOperator {
    const SCHEMA: &'static str = SCHEMA;

    fn open(_cx: Ctx<'static>, _settings: &[u8]) -> Result<Self, Fail> {
        Ok(Self)
    }
}

fn loopback(peer: &str) -> bool {
    let host = match peer.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or(""),
        None => match peer.rsplit_once(':') {
            Some((host, port))
                if !host.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) =>
            {
                host
            }
            _ => peer,
        },
    };
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

fn admits(path: &str, peer: &str) -> bool {
    path == CONSENT_PATH && loopback(peer)
}

impl Auth for OidfOperator {
    const METHODS: Methods = Methods::VERIFY;
    const FACTS: Facts = Facts::NONE;

    fn verify<'w>(
        &self,
        _cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        if !admits(req.path, req.peer) {
            return Err(Deny::NotMine.into());
        }
        let mut id = v.allow(OPERATOR)?;
        id.group("operator")?;
        id.cache_s(0)?;
        Ok(id.done())
    }
}

busbar_plugin_sdk::typed_plugin!(Auth, OidfOperator, former_names: "oidf-operator", name: "busbar-oidf-operator");
busbar_plugin_sdk::export!(PLUGIN);
