// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RIG ONLY, NEVER SHIPPED: the operator's signed-in browser, for the OIDF FAPI2 conformance rig
//! (`examples/oidf_conformance`). This is NOT part of the dropped-in `busbar-auth-oidc` image: it is
//! a separate cdylib example the rig builds, packs unsigned and loads only into the subject config
//! it generates (MAIN ruling, 8 Dec: option (b), a rig-only `admin_auth` module).
//!
//! WHY. Core's authorization server asks the resource owner (the operator) on the consent page,
//! which lives on the ADMIN listener (`/oauth/consent`, `RouteAuth::Admin`). An operator's browser
//! is signed in to the admin plane; the OIDF suite's browser (HtmlUnit, inside the suite JVM) can
//! only follow redirects and press buttons, and has no way to present the admin-tokens bearer. So
//! the rig's `auth.admin_auth` names this module, which admits the operator for exactly one thing:
//! a request from a loopback peer to the consent page. Every other admin path, and every
//! non-loopback peer, is `NotMine` (and with no other admin module, refused). The consent page's
//! own checks (its CSRF token bound to its form cookie, the posting origin, the pushed request it
//! answers) are core's and are unchanged.

use busbar_plugin_sdk::typed::auth::{Answer, Auth, Deny, Facts, Methods, Now, Request, Verdict};
use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

/// The one admin path this module answers: core's consent page (busbar-core-oauth2
/// `OPERATOR_CONSENT_PATH`).
const CONSENT_PATH: &str = "/oauth/consent";

/// The subject an admitted request is the operator as.
const OPERATOR: &str = "oidf-rig-operator";

/// The settings: none (an empty object).
const SCHEMA: &str = r#"{"type":"object","additionalProperties":false}"#;

/// The rig's stand-in for a signed-in operator browser.
#[derive(Debug)]
pub struct OidfOperator;

impl Plugin for OidfOperator {
    const SCHEMA: &'static str = SCHEMA;

    fn open(_cx: Ctx<'static>, _settings: &[u8]) -> Result<Self, Fail> {
        Ok(Self)
    }
}

/// Whether `peer` (`<ip>:<port>`, `[<ipv6>]:<port>` or a bare address) is a loopback address.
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

impl Auth for OidfOperator {
    const METHODS: Methods = Methods::VERIFY;
    const FACTS: Facts = Facts::NONE;

    fn verify<'w>(
        &self,
        _cx: Ctx<'_>,
        req: &Request<'_>,
        v: Verdict<'w, Now<'_>>,
    ) -> Result<Answer<'w>, Fail> {
        if req.path != CONSENT_PATH || !loopback(req.peer) {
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
