// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin settings parser and canonicalizer. `ca_cert_pem` (`{"$trust": n}`) and `client_secret`
//! (`{"$secret": n}`) arrive as host-bound handles; refusals name keys only, never values.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::need::{egress, SecretHandle, TrustHandle};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

pub(crate) const DEFAULT_ROLE_CLAIM: &str = "groups";

pub(crate) const DEFAULT_JWKS_TTL_SECS: u64 = 3_600;

pub(crate) const RETIRED: &[(&str, &str)] = &[(
    "jwks_min_refetch_secs",
    "settings.jwks_min_refetch_secs: dropped; core rate-limits the refetch of an unknown key \
     (auth.unknown_key_refresh_s)",
)];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum SubjectClaim {
    /// Standard OIDC `sub` claim (OIDC Core 1.0 §5.7).
    #[default]
    Sub,
    /// Microsoft Entra ID tenant-wide `oid`.
    Oid,
}

impl SubjectClaim {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Sub => "sub",
            Self::Oid => "oid",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    pub issuer: String,
    pub audience: String,
    pub jwks_url: Option<String>,
    pub role_claim: Option<String>,
    pub subject_claim: Option<SubjectClaim>,
    pub jwks_ttl_secs: Option<u64>,
    pub trust: Option<u32>,
    pub client_id: Option<String>,
    pub scopes: Vec<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub client_secret: Option<u32>,
}

pub(crate) fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

impl Config {
    pub(crate) fn role_claim(&self) -> &str {
        self.role_claim.as_deref().unwrap_or(DEFAULT_ROLE_CLAIM)
    }

    pub(crate) fn subject_claim(&self) -> SubjectClaim {
        self.subject_claim.unwrap_or_default()
    }

    pub(crate) fn jwks_ttl_secs(&self) -> u64 {
        self.jwks_ttl_secs.unwrap_or(DEFAULT_JWKS_TTL_SECS).max(1)
    }

    pub(crate) fn client_id(&self) -> &str {
        self.client_id.as_deref().unwrap_or(&self.audience)
    }

    pub(crate) fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.strip_suffix('/').unwrap_or(&self.issuer)
        )
    }

    pub(crate) fn needs_discovery(&self) -> bool {
        self.jwks_url.is_none()
            || self.authorization_endpoint.is_none()
            || self.token_endpoint.is_none()
    }

    pub(crate) fn trust(&self) -> TrustHandle {
        self.trust.map_or(TrustHandle::NONE, TrustHandle)
    }

    // OPEN_WEB rejects added trust anchors; an operator CA requires DEFAULT (which trusts that CA alone).
    pub(crate) fn issuer_egress(&self) -> u32 {
        if self.trust.is_some() {
            egress::DEFAULT
        } else {
            egress::OPEN_WEB
        }
    }

    /// Operator-written fetch URLs declared to core as `OPERATOR_INFRASTRUCTURE` during `check`.
    pub(crate) fn operator_fetches(&self) -> Vec<String> {
        let mut urls = Vec::with_capacity(3);
        if self.needs_discovery() {
            urls.push(self.discovery_url());
        }
        urls.extend(self.jwks_url.iter().cloned());
        urls.extend(self.token_endpoint.iter().cloned());
        urls
    }

    /// Use `OPERATOR_INFRASTRUCTURE` only when `url` matches an operator-written origin; discovered
    /// off-origin URLs stay in `ordinary` so private-address guards remain enforced.
    pub(crate) fn egress_for(&self, url: &str, ordinary: u32) -> u32 {
        let Some(origin) = origin_of(url) else {
            return ordinary;
        };
        if self
            .operator_fetches()
            .iter()
            .any(|written| origin_of(written).as_ref() == Some(&origin))
        {
            egress::OPERATOR_INFRASTRUCTURE
        } else {
            ordinary
        }
    }

    pub(crate) fn secret(&self) -> Option<SecretHandle> {
        self.client_secret.map(SecretHandle)
    }

    pub(crate) fn read(value: &Value) -> Result<(Config, Vec<String>), Fail> {
        let Some(members) = value.as_object() else {
            return Err(config_refusal("settings: must be an object"));
        };
        let mut notes = Vec::new();
        for (key, member) in members.iter() {
            if let Some((_, note)) = RETIRED.iter().find(|(name, _)| *name == key) {
                optional_u64(value, key)?;
                notes.push((*note).to_owned());
            } else if !KNOWN.contains(&key) {
                return Err(config_refusal(format!(
                    "settings.{}: not a setting of this plugin",
                    word(key)
                )));
            } else if member.is_null() && !NEVER_NULL.contains(&key) {
                notes.push(format!(
                    "settings.{key}: null is the same as absent; dropped"
                ));
            }
        }
        let issuer = required(value, "issuer")?;
        if issuer.trim() != issuer {
            return Err(config_refusal(
                "settings.issuer: must not have surrounding whitespace",
            ));
        }
        let audience = required(value, "audience")?;
        // The smallest supported JWS has a 20-byte encoded {"alg":"ES256"} header,
        // two dots and an 86-byte encoded P-256 signature. The remaining unpadded
        // base64url payload also bounds the issuer below the login state's u16 limit.
        const MAX_PAYLOAD: usize = (crate::jwt::MAX_JWT_BYTES - 20 - 2 - 86) * 3 / 4;
        // Either subject claim (sub or oid) needs one character. Count JSON escaping
        // in both configured strings, including their four surrounding quotes.
        const CLAIMS: usize = r#"{"iss":"","aud":"","sub":"x","exp":9e9}"#.len() - 4;
        if issuer.len() + audience.len() > MAX_PAYLOAD
            || CLAIMS + quoted(issuer).len() + quoted(audience).len() > MAX_PAYLOAD
        {
            return Err(config_refusal(
                "settings.issuer and settings.audience: required claims cannot fit in a compact JWT",
            ));
        }
        let config = Config {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            jwks_url: optional_text(value, "jwks_url")?,
            role_claim: optional_text(value, "role_claim")?,
            subject_claim: optional_subject_claim(value)?,
            jwks_ttl_secs: optional_u64(value, "jwks_ttl_secs")?,
            trust: optional_ref(value, "ca_cert_pem", "$trust")?,
            client_id: optional_text(value, "client_id")?,
            scopes: scopes(value)?,
            authorization_endpoint: optional_text(value, "authorization_endpoint")?,
            token_endpoint: optional_text(value, "token_endpoint")?,
            client_secret: optional_ref(value, "client_secret", "$secret")?,
        };
        config.check_urls()?;
        Ok((config, notes))
    }

    // Syntax-only http(s) check; plaintext transport policy is enforced by the host destination guard.
    fn check_urls(&self) -> Result<(), Fail> {
        let issuer = url_of("issuer", &self.issuer)?;
        if issuer.query().is_some() || issuer.fragment().is_some() {
            return Err(config_refusal(
                "settings.issuer: must not carry a query or a fragment",
            ));
        }
        if let Some(url) = &self.jwks_url {
            url_of("jwks_url", url)?;
        }
        if let Some(url) = &self.token_endpoint {
            if url_of("token_endpoint", url)?.fragment().is_some() {
                return Err(config_refusal(
                    "settings.token_endpoint: must not carry a fragment",
                ));
            }
        }
        if let Some(url) = &self.authorization_endpoint {
            let parsed = url_of("authorization_endpoint", url)?;
            if parsed.fragment().is_some() {
                return Err(config_refusal(
                    "settings.authorization_endpoint: must not carry a fragment",
                ));
            }
            if parsed.scheme() == "http" && !is_loopback_host(&parsed) {
                return Err(config_refusal(
                    "settings.authorization_endpoint: must use HTTPS outside loopback",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn canonical(&self) -> String {
        let mut members: Vec<String> = Vec::with_capacity(12);
        text(&mut members, "issuer", &self.issuer);
        text(&mut members, "audience", &self.audience);
        if let Some(v) = &self.jwks_url {
            text(&mut members, "jwks_url", v);
        }
        if let Some(v) = &self.role_claim {
            text(&mut members, "role_claim", v);
        }
        if let Some(v) = self.subject_claim {
            text(&mut members, "subject_claim", v.as_str());
        }
        if let Some(v) = &self.client_id {
            text(&mut members, "client_id", v);
        }
        if let Some(v) = &self.authorization_endpoint {
            text(&mut members, "authorization_endpoint", v);
        }
        if let Some(v) = &self.token_endpoint {
            text(&mut members, "token_endpoint", v);
        }
        if let Some(v) = self.jwks_ttl_secs {
            members.push(format!("\"jwks_ttl_secs\":{v}"));
        }
        if let Some(n) = self.trust {
            members.push(format!("\"ca_cert_pem\":{{\"$trust\":{n}}}"));
        }
        if let Some(n) = self.client_secret {
            members.push(format!("\"client_secret\":{{\"$secret\":{n}}}"));
        }
        if !self.scopes.is_empty() {
            let list: Vec<String> = self.scopes.iter().map(|s| quoted(s)).collect();
            members.push(format!("\"scopes\":[{}]", list.join(",")));
        }
        format!("{{{}}}", members.join(","))
    }
}

const KNOWN: &[&str] = &[
    "issuer",
    "audience",
    "jwks_url",
    "role_claim",
    "subject_claim",
    "jwks_ttl_secs",
    "ca_cert_pem",
    "client_id",
    "scopes",
    "authorization_endpoint",
    "token_endpoint",
    "client_secret",
];

const NEVER_NULL: &[&str] = &["issuer", "audience", "scopes"];

fn word(key: &str) -> String {
    key.chars().take(32).flat_map(char::escape_debug).collect()
}

fn text(members: &mut Vec<String>, key: &str, value: &str) {
    members.push(format!("\"{key}\":{}", quoted(value)));
}

fn quoted(text: &str) -> String {
    sonic_rs::to_string(text).unwrap_or_else(|_| String::from("\"\""))
}

fn required<'v>(value: &'v Value, key: &str) -> Result<&'v str, Fail> {
    match value.get(key).and_then(|v| v.as_str()) {
        Some(text) if !text.trim().is_empty() => Ok(text),
        Some(_) => Err(config_refusal(format!("settings.{key}: must not be blank"))),
        None => Err(config_refusal(format!(
            "settings.{key}: required, and must be a string"
        ))),
    }
}

fn optional_text(value: &Value, key: &str) -> Result<Option<String>, Fail> {
    match value.get(key) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => match v.as_str() {
            Some(text) if !text.trim().is_empty() => Ok(Some(text.to_owned())),
            Some(_) => Err(config_refusal(format!(
                "settings.{key}: omit it rather than leave it blank"
            ))),
            None => Err(config_refusal(format!("settings.{key}: must be a string"))),
        },
    }
}

fn optional_subject_claim(value: &Value) -> Result<Option<SubjectClaim>, Fail> {
    match value.get("subject_claim") {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => match v.as_str() {
            Some("sub") => Ok(Some(SubjectClaim::Sub)),
            Some("oid") => Ok(Some(SubjectClaim::Oid)),
            _ => Err(config_refusal(
                "settings.subject_claim: must be \"sub\" or \"oid\"",
            )),
        },
    }
}

fn optional_u64(value: &Value, key: &str) -> Result<Option<u64>, Fail> {
    match value.get(key) {
        None => Ok(None),
        Some(v) if v.is_null() => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            config_refusal(format!(
                "settings.{key}: must be a non-negative whole number"
            ))
        }),
    }
}

fn optional_ref(value: &Value, key: &str, tag: &str) -> Result<Option<u32>, Fail> {
    let Some(member) = value.get(key) else {
        return Ok(None);
    };
    if member.is_null() {
        return Ok(None);
    }
    let bound = member
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|_| member.get(tag))
        .and_then(|n| n.as_u64())
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n >= 1)
        .map(u32::from);
    bound.map(Some).ok_or_else(|| {
        config_refusal(format!(
            "settings.{key}: must be a reference core binds ({{\"{tag}\": n}}), not a literal"
        ))
    })
}

// RFC 6749 §3.3 scope-token validation.
fn scopes(value: &Value) -> Result<Vec<String>, Fail> {
    let Some(member) = value.get("scopes") else {
        return Ok(Vec::new());
    };
    let Some(list) = member.as_array() else {
        return Err(config_refusal("settings.scopes: must be a list of strings"));
    };
    let mut out = Vec::with_capacity(list.len());
    for (at, entry) in list.iter().enumerate() {
        let Some(scope) = entry.as_str() else {
            return Err(config_refusal(format!(
                "settings.scopes[{at}]: must be a string"
            )));
        };
        if scope.is_empty()
            || !scope
                .bytes()
                .all(|byte| matches!(byte, b'!' | b'#'..=b'[' | b']'..=b'~'))
        {
            return Err(config_refusal(format!(
                "settings.scopes[{at}]: must be one OAuth scope token (RFC 6749 §3.3)"
            )));
        }
        out.push(scope.to_owned());
    }
    Ok(out)
}

// Normalized (scheme, host, port) matching the host endpoint check (lowercase host, trailing dot stripped).
fn origin_of(url: &str) -> Option<(String, String, u16)> {
    let parsed = url::Url::parse(url).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    Some((scheme.to_owned(), host, parsed.port_or_known_default()?))
}

pub(crate) fn is_loopback_host(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(domain)) => {
            let name = domain.strip_suffix('.').unwrap_or(domain);
            name == "localhost" || name.ends_with(".localhost")
        }
        None => false,
    }
}

fn url_of(key: &str, value: &str) -> Result<url::Url, Fail> {
    if value.trim() != value {
        return Err(config_refusal(format!(
            "settings.{key}: must not have surrounding whitespace"
        )));
    }
    let parsed = url::Url::parse(value)
        .map_err(|_| config_refusal(format!("settings.{key}: must be a valid URL")))?;
    if value.chars().any(char::is_control) {
        return Err(config_refusal(format!(
            "settings.{key}: must not carry control characters"
        )));
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(config_refusal(format!(
            "settings.{key}: must be an http or https URL"
        )));
    }
    Ok(parsed)
}
