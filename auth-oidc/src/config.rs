// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The instance settings: what the operator's `identity-providers:` entry holds for this plugin, read from the
//! JSON core binds and hands to `check` and `open`.
//!
//! The two secret-bearing positions arrive as core's references (IF §12.7): `ca_cert_pem` (an operator CA, a
//! D_TRUST_PATH) as `{"$trust": n}` and `client_secret` (the confidential client's secret, a D_SECRET_PATH, which
//! core fills from the provider's `client_secret` setting) as `{"$secret": n}`. The plugin reads `n`, never the value behind
//! it: the CA goes out as the `trust` of each Need that needs it and the secret is read through the SECRET Need at
//! the one login step that sends it.
//!
//! Every refusal is `R_CONFIG`, names the key and never echoes a value.

use busbar_plugin_sdk::fail::{refused, Fail};
use busbar_plugin_sdk::need::{egress, SecretHandle, TrustHandle};
use sonic_rs::{JsonContainerTrait, JsonValueTrait, Value};

/// The default role/group claim name: the token claim read into the identity's groups when the operator does not
/// set `role_claim`, and the value the Entra >200-groups overage guard keys on.
pub(crate) const DEFAULT_ROLE_CLAIM: &str = "groups";

/// The default JWKS lifetime (seconds): when `refresh` runs again on its own. A key the set does not name is
/// KEYS_STALE and core refreshes then, whatever this says.
pub(crate) const DEFAULT_JWKS_TTL_SECS: u64 = 3_600;

/// The keys 1.5.5 settings carried that this release no longer reads, dropped by `open` with a report line:
/// `jwks_min_refetch_secs` bounded the plugin's own kid-rotation refetch; core owns that rate limit now
/// (`auth.unknown_key_refresh_s`, IF §8.3 KEYS_STALE).
pub(crate) const RETIRED: &[(&str, &str)] = &[(
    "jwks_min_refetch_secs",
    "settings.jwks_min_refetch_secs: dropped; core rate-limits the refetch of an unknown key \
     (auth.unknown_key_refresh_s)",
)];

/// Which immutable claim identifies the Busbar principal for this issuer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum SubjectClaim {
    /// Standard OIDC `sub` claim (OpenID Connect Core §5.7).
    #[default]
    Sub,
    /// Microsoft Entra ID tenant-wide `oid` object identifier.
    Oid,
}

impl SubjectClaim {
    /// The JWT claim name pinned for this issuer's principal.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Sub => "sub",
            Self::Oid => "oid",
        }
    }
}

/// The settings, as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Config {
    /// The token `iss` to require, exact match.
    pub issuer: String,
    /// The audience a bearer's `aud` must contain.
    pub audience: String,
    /// The JWKS endpoint, when configured (else discovered from the issuer).
    pub jwks_url: Option<String>,
    /// The claim read into the identity's groups, when set (else [`DEFAULT_ROLE_CLAIM`]).
    pub role_claim: Option<String>,
    /// Which immutable claim (`sub` or `oid`) is pinned for this issuer's principal, when set
    /// (else [`SubjectClaim::Sub`]).
    pub subject_claim: Option<SubjectClaim>,
    /// The JWKS lifetime, when set (else [`DEFAULT_JWKS_TTL_SECS`]).
    pub jwks_ttl_secs: Option<u64>,
    /// The operator CA reference (`{"$trust": n}`), when set.
    pub trust: Option<u32>,
    /// The OAuth `client_id`, when set (else the audience).
    pub client_id: Option<String>,
    /// Extra scopes, beside the always-requested `openid`.
    pub scopes: Vec<String>,
    /// The IdP authorize endpoint, when configured (else discovered).
    pub authorization_endpoint: Option<String>,
    /// The IdP token endpoint, when configured (else discovered).
    pub token_endpoint: Option<String>,
    /// The confidential client's secret reference (`{"$secret": n}`), when set.
    pub client_secret: Option<u32>,
}

/// The refusal of settings no supported shape matches, as `R_CONFIG` text naming the key.
pub(crate) fn config_refusal(text: impl Into<std::borrow::Cow<'static, str>>) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

impl Config {
    /// The role claim in effect.
    pub(crate) fn role_claim(&self) -> &str {
        self.role_claim.as_deref().unwrap_or(DEFAULT_ROLE_CLAIM)
    }

    /// The pinned principal identity claim in effect (`sub` by default).
    pub(crate) fn subject_claim(&self) -> SubjectClaim {
        self.subject_claim.unwrap_or_default()
    }

    /// The JWKS lifetime in effect, at least one second.
    pub(crate) fn jwks_ttl_secs(&self) -> u64 {
        self.jwks_ttl_secs.unwrap_or(DEFAULT_JWKS_TTL_SECS).max(1)
    }

    /// The OAuth `client_id` to present: the explicit one, else the audience (the common confidential-client case
    /// where the app's client id IS the token audience).
    pub(crate) fn client_id(&self) -> &str {
        self.client_id.as_deref().unwrap_or(&self.audience)
    }

    /// Where the discovery document of this issuer is served.
    pub(crate) fn discovery_url(&self) -> String {
        format!(
            "{}/.well-known/openid-configuration",
            self.issuer.strip_suffix('/').unwrap_or(&self.issuer)
        )
    }

    /// Whether discovery can matter to this instance: some endpoint it uses is not configured.
    pub(crate) fn needs_discovery(&self) -> bool {
        self.jwks_url.is_none()
            || self.authorization_endpoint.is_none()
            || self.token_endpoint.is_none()
    }

    /// The operator CA as the `trust` of a Need (`TrustHandle::NONE` = the policy roots only).
    pub(crate) fn trust(&self) -> TrustHandle {
        self.trust.map_or(TrustHandle::NONE, TrustHandle)
    }

    /// The ORDINARY class of a discovery or key-set fetch whose origin the operator did not write ([`Config::egress_for`]):
    /// the open-web class with public roots by default; an operator CA switches it to the default class with that CA
    /// as the sole trust anchor. The host guard applies `outbound.block_private_addresses` to private and loopback
    /// destinations in both classes, as on 1.5.5.
    pub(crate) fn issuer_egress(&self) -> u32 {
        if self.trust.is_some() {
            egress::DEFAULT
        } else {
            egress::OPEN_WEB
        }
    }

    /// The URLs `check` declares as FETCH endpoints, each in the operator-infrastructure class: the discovery
    /// document (the issuer's origin) while an endpoint is left to it, and the key set and the token endpoint when
    /// named. Each is a value the operator wrote at a declared `fetch` position (`/issuer`, `/jwks_url`,
    /// `/token_endpoint`), so core admits it (BUSBAR-3164 otherwise) and lends it private reach.
    pub(crate) fn operator_fetches(&self) -> Vec<String> {
        let mut urls = Vec::with_capacity(3);
        if self.needs_discovery() {
            urls.push(self.discovery_url());
        }
        urls.extend(self.jwks_url.iter().cloned());
        urls.extend(self.token_endpoint.iter().cloned());
        urls
    }

    /// The egress class of one request to `url` (G4-PRIVATE-IDP): the operator-infrastructure class when `url`'s
    /// scheme, host and port equal those of one of [`Config::operator_fetches`] (an origin the operator wrote,
    /// declared at `check`: core admits it only as declared and lends it private reach), else `ordinary`, the class
    /// 1.5.5 used for it. A URL the discovery document names is the provider's, never the operator's: it gains
    /// private reach only at an origin the operator wrote, and anywhere else (a public key-set host that differs from
    /// the issuer, as Google's) it is reached under the ordinary egress rules, unchanged.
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

    /// The client secret's handle, when configured.
    pub(crate) fn secret(&self) -> Option<SecretHandle> {
        self.client_secret.map(SecretHandle)
    }

    /// The settings read out of `value`, and one line per conversion step taken (never a value). A document in an
    /// older shape (a `null` optional, a retired key) is converted, so it has a line; a document in no shape this
    /// plugin takes is refused.
    ///
    /// # Errors
    /// `R_CONFIG`, naming the key and never echoing a value.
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

    /// The URLs the settings name: each must be a plain http(s) URL. Whether a plaintext one may be dialed is the
    /// host's destination guard's, never this plugin's (TRANSPORT-SECURITY-POLICY §5).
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
            if url_of("authorization_endpoint", url)?.fragment().is_some() {
                return Err(config_refusal(
                    "settings.authorization_endpoint: must not carry a fragment",
                ));
            }
        }
        Ok(())
    }

    /// The canonical settings JSON: only what the document set, none of the retired keys, no `null`.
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

/// Every key the settings may carry.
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

/// The keys whose `null` does not read as absent (every other key's does).
const NEVER_NULL: &[&str] = &["issuer", "audience", "scopes"];

/// `key` as a Fail text names it: short and printable (a key from the document is the operator's, but it is cut
/// and escaped all the same).
fn word(key: &str) -> String {
    key.chars().take(32).flat_map(char::escape_debug).collect()
}

/// One `"key": "value"` member of the canonical settings.
fn text(members: &mut Vec<String>, key: &str, value: &str) {
    members.push(format!("\"{key}\":{}", quoted(value)));
}

/// `text` as a JSON string.
fn quoted(text: &str) -> String {
    sonic_rs::to_string(text).unwrap_or_else(|_| String::from("\"\""))
}

/// A required non-blank string.
fn required<'v>(value: &'v Value, key: &str) -> Result<&'v str, Fail> {
    match value.get(key).and_then(|v| v.as_str()) {
        Some(text) if !text.trim().is_empty() => Ok(text),
        Some(_) => Err(config_refusal(format!("settings.{key}: must not be blank"))),
        None => Err(config_refusal(format!(
            "settings.{key}: required, and must be a string"
        ))),
    }
}

/// An optional non-blank string (`null` is absent).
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

/// An optional pinned subject claim (`"sub"` or `"oid"`; `null` is absent).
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

/// An optional unsigned integer (`null` is absent).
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

/// An optional core reference `{"<tag>": n}` (`null` is absent): `n` is the position core bound.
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

/// The `scopes` list: one RFC 6749 §3.3 scope-token per string.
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

/// A URL's origin as the host's endpoint check compares it: the scheme, the host (lower case, IDNA-mapped, an IPv6
/// literal bracketed; one trailing dot removed) and the port (explicit, else the scheme's default). `None` for
/// anything that is not an http(s) URL with a host.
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

/// `value` as a URL of the settings key `key`: parsable, http or https, no control characters.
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
