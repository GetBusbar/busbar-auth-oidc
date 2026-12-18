// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The browser login: the OIDC authorization-code flow with PKCE (IF §8.3 `login`, `FB_LOGIN_REDIRECT`).
//!
//! **BEGIN** mints the login's PKCE pair (RFC 7636): 32 bytes from the host's DRBG, base64url without padding, are
//! the `code_verifier` (43 characters, §4.1), and base64url-no-pad of its SHA-256 through the host's `digest` is the
//! `code_challenge` (§4.2, S256). A DRBG or digest error is FAILED, never a fallback. It answers REDIRECT, the
//! issuer's authorize URL (`response_type=code`, `client_id`, `redirect_uri`, `scope`, `state` = core's
//! L_STATE_KEY, that `code_challenge` with `code_challenge_method=S256`, `nonce` = core's L_NONCE), and STATE, the
//! issuer asked and the verifier, which core seals server side and hands back to COMPLETE.
//!
//! **STATE layout** (this plugin's own; core treats it as opaque bytes):
//! `issuer length (2 bytes, big-endian) ‖ issuer (UTF-8) ‖ code_verifier (exactly 43 bytes, base64url alphabet)`.
//! The length prefix makes the split unambiguous whatever bytes the issuer holds.
//!
//! **COMPLETE** takes the verifier from STATE only: a STATE that does not parse in that layout, carries no verifier,
//! or names an issuer other than the configured one is REFUSED SECURITY_CHECK. It exchanges the callback's `code` at
//! the token endpoint (`grant_type=authorization_code`, `code`, `redirect_uri`, `client_id`, the STATE's verifier as
//! `code_verifier`, and the client secret when core bound one), binds the answer's `id_token` to core's L_NONCE,
//! verifies it against the provider's keys with the `client_id` as its audience, and answers the identity.
//!
//! Core mints the state key and the nonce; core's L_CODE_CHALLENGE and L_CODE_VERIFIER (retired, E01 phase 2) are
//! never read. The outcomes are the IF's (round 21): the provider not reached or answering an error is FAILED
//! (F_UNAVAILABLE, F_TIMEOUT or F_UPSTREAM) with the provider's `Retry-After` as `FACT_RETRY_AFTER_S` when it sent
//! one; a state, nonce or issuer check that fails is REFUSED SECURITY_CHECK; the provider declining the user is any
//! other REFUSED. The plugin never chooses the page, the status or the delay core shows.

use crate::credential_json::{self, Claims, Fields};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::host::{ct_eq, level, Hash};
use busbar_plugin_sdk::need::egress;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::auth::{self, Deny, LoginIn, LoginRecord};

use crate::claims::{Identity, Verifier};
use crate::form::{query_value, Form};
use crate::http::{outage, with_retry_after, Endpoint, FORM_HEADERS, MAX_BODY};
use crate::io::{Call, Io};
use crate::jwt;
use crate::keys::Provider;
use crate::verify::{judge, Verdict};

/// Authorization callback error codes safe to name in logs (RFC 6749 §4.1.2.1 and OIDC Core §3.1.2.6).
const CALLBACK_ERRORS: &[&str] = &[
    "invalid_request",
    "unauthorized_client",
    "access_denied",
    "unsupported_response_type",
    "invalid_scope",
    "server_error",
    "temporarily_unavailable",
    "interaction_required",
    "login_required",
    "account_selection_required",
    "consent_required",
    "invalid_request_uri",
    "invalid_request_object",
    "request_not_supported",
    "request_uri_not_supported",
    "registration_not_supported",
];

/// The RFC 6749 §5.2 error codes a token endpoint answers a refused exchange with.
const OAUTH_ERRORS: &[&str] = &[
    "invalid_request",
    "invalid_client",
    "invalid_grant",
    "unauthorized_client",
    "unsupported_grant_type",
    "invalid_scope",
];

/// The random bytes a PKCE verifier is drawn from (RFC 7636 §4.1: a 32-octet sequence).
const VERIFIER_OCTETS: usize = 32;
/// The verifier's length: base64url without padding of [`VERIFIER_OCTETS`] bytes.
pub(crate) const VERIFIER_LEN: usize = 43;
/// The STATE's issuer-length prefix, in bytes (big-endian).
const STATE_ISSUER_LEN: usize = 2;

/// BEGIN's inputs.
#[derive(Debug)]
pub(crate) struct Begin {
    pub(crate) connect: bool,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) state_key: Option<String>,
    pub(crate) nonce: Option<String>,
    pub(crate) scope: Option<String>,
}

/// COMPLETE's inputs.
pub(crate) struct Complete {
    pub(crate) connect: bool,
    pub(crate) callback_query: Option<SecureVec>,
    /// The STATE BEGIN answered (it holds the verifier), in a wiped holder.
    pub(crate) state: Option<SecureVec>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) nonce: Option<String>,
}

/// One login step's input.
pub(crate) enum Step {
    /// The redirect to the provider.
    Begin(Begin),
    /// The callback from it.
    Complete(Complete),
}

impl Step {
    /// The inputs of `step` as core sent them, read through `LoginIn::records`. A step other than BEGIN and
    /// COMPLETE (a username and password) is not served. L_CODE_CHALLENGE and L_CODE_VERIFIER (retired, E01 phase
    /// 2) are never read: the PKCE pair is this plugin's own, never core's.
    ///
    /// # Errors
    /// `R_UNSUPPORTED` for another step, `R_INVALID` for records that do not frame or are not text.
    pub(crate) fn of(step: auth::Step, i: LoginIn<'_>) -> Result<Step, Fail> {
        Step::from_records(step, i.records())
    }

    /// The inputs of `step` from core's L_* records in order, as the legacy record walk read them: every record is
    /// judged before the step is, so a request that does not frame (`Malformed`) or an L_REDIRECT_URI,
    /// L_STATE_KEY, L_NONCE, L_SCOPE or L_CALLBACK_QUERY that is not UTF-8 is `R_INVALID` whatever the step.
    /// L_STATE is raw bytes and L_CONNECT is present whatever its body; a record read twice keeps the last.
    /// L_RETURN_TO, L_USERNAME, L_PASSWORD and records a login does not name are not read. L_CHALLENGE and
    /// L_PRIOR_GRANT (auth revision 2) are inputs of a caller-connection login only (a STYLE_CHALLENGE style), so
    /// either one, whatever its body, makes the login a caller connection, which BEGIN and COMPLETE refuse.
    ///
    /// # Errors
    /// `R_INVALID` for records that do not frame or are not text, then `R_UNSUPPORTED` for another step.
    pub(crate) fn from_records<'a>(
        step: auth::Step,
        records: impl IntoIterator<Item = LoginRecord<'a>>,
    ) -> Result<Step, Fail> {
        let mut connect = false;
        let mut redirect_uri = None;
        let mut state_key = None;
        let mut nonce = None;
        let mut scope = None;
        let mut callback_query = None;
        let mut state = None;
        for rec in records {
            match rec {
                LoginRecord::Connect(_) => connect = true,
                LoginRecord::RedirectUri(body) => redirect_uri = Some(text(body)?.to_owned()),
                LoginRecord::StateKey(body) => state_key = Some(text(body)?.to_owned()),
                LoginRecord::Nonce(body) => nonce = Some(text(body)?.to_owned()),
                LoginRecord::Scope(body) => scope = Some(text(body)?.to_owned()),
                LoginRecord::CallbackQuery(body) => {
                    callback_query = Some(SecureVec::from(text(body)?.as_bytes()))
                }
                LoginRecord::State(body) => state = Some(SecureVec::from(body)),
                LoginRecord::Malformed => return Err(not_records()),
                // Auth revision 2: only a caller connection of a STYLE_CHALLENGE style carries these. This plugin
                // states no such style and serves redirect logins only, so the login is refused as a caller
                // connection rather than served as if the records were not there.
                LoginRecord::Challenge(_) | LoginRecord::PriorGrant(_) => connect = true,
                LoginRecord::ReturnTo(_)
                | LoginRecord::Username(_)
                | LoginRecord::Password(_)
                | LoginRecord::Other => {}
            }
        }
        match step {
            auth::Step::Begin => Ok(Step::Begin(Begin {
                connect,
                redirect_uri,
                state_key,
                nonce,
                scope,
            })),
            auth::Step::Complete => Ok(Step::Complete(Complete {
                connect,
                callback_query,
                state,
                redirect_uri,
                nonce,
            })),
            auth::Step::Credential | auth::Step::Other(_) => Err(not_served()),
        }
    }
}

/// The refusal of login records that do not frame or a text record that is not UTF-8: REFUSED R_INVALID with no
/// text, what the legacy walk's `RecErr` answered.
fn not_records() -> Fail {
    Fail::refused(refused::R_INVALID)
}

/// A text record's body, or `not_records`.
fn text(body: &[u8]) -> Result<&str, Fail> {
    core::str::from_utf8(body).map_err(|_| not_records())
}

/// The refusal of a step this plugin does not serve (a username and password).
pub(crate) fn not_served() -> Fail {
    Fail::refused_because(
        refused::R_UNSUPPORTED,
        "this plugin serves redirect logins only",
    )
}

/// What one login step answers: BEGIN's redirect, or COMPLETE's verified identity.
pub(crate) enum Outcome {
    /// Send the browser to `url`; core seals `state` and hands it back to COMPLETE.
    Redirect {
        /// The authorize URL.
        url: String,
        /// The STATE, in this plugin's layout.
        state: SecureVec,
    },
    /// The user logged in.
    Admit(Identity),
}

fn invalid(what: &'static str) -> Fail {
    Fail::refused_because(refused::R_INVALID, what)
}

fn security(what: &'static str) -> Fail {
    Deny::SecurityCheck.because(what)
}

/// One login step.
///
/// # Errors
/// The IF's login outcomes, as the `Fail` the call answers.
pub(crate) async fn login<I: Io>(io: &I, provider: &Provider, step: Step) -> Result<Outcome, Fail> {
    match step {
        Step::Begin(input) => begin(io, provider, &input),
        Step::Complete(input) => complete(io, provider, input).await,
    }
}

fn not_a_connection() -> Fail {
    Fail::refused_because(
        refused::R_UNSUPPORTED,
        "this plugin serves user logins only, not caller connections",
    )
}

fn begin<I: Io>(io: &I, provider: &Provider, input: &Begin) -> Result<Outcome, Fail> {
    if input.connect {
        return Err(not_a_connection());
    }
    let redirect_uri = input
        .redirect_uri
        .as_deref()
        .ok_or_else(|| invalid("the login carries no L_REDIRECT_URI"))?;
    let state_key = input
        .state_key
        .as_deref()
        .ok_or_else(|| invalid("the login carries no L_STATE_KEY"))?;
    // A login with no nonce could never bind its id_token to the request.
    let nonce = input
        .nonce
        .as_deref()
        .filter(|n| !n.is_empty())
        .ok_or_else(|| {
            invalid("the login carries no L_NONCE, so its id_token could not be bound to it")
        })?;
    let cfg = provider.config();
    let Some(endpoint) = cfg
        .authorization_endpoint
        .as_deref()
        .or_else(|| provider.discovered_authorization())
    else {
        io.log(
            level::WARN,
            0,
            "no authorization_endpoint was configured or discovered at open; browser login refused",
        );
        return Err(Fail::refused_because(
            refused::R_DENIED,
            "no authorization_endpoint is configured or discovered",
        ));
    };
    if cfg.token_endpoint.is_none()
        && provider
            .discovered()
            .is_some_and(|metadata| metadata.token_endpoint.is_none())
    {
        return Err(missing_token_endpoint(io));
    }
    let extra: Vec<&str> = input
        .scope
        .as_deref()
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    let (verifier, challenge) = pkce_pair(io)?;
    let state = state_of(&cfg.issuer, &verifier)?;
    drop(verifier);
    let url = authorize_url(
        endpoint,
        cfg.client_id(),
        &scope_value(&cfg.scopes, &extra),
        redirect_uri,
        state_key,
        &challenge,
        nonce,
    )?;
    Ok(Outcome::Redirect { url, state })
}

/// A fresh PKCE pair (RFC 7636 §4.1, §4.2): the `code_verifier`, base64url without padding of
/// [`VERIFIER_OCTETS`] bytes from the host's DRBG ([`VERIFIER_LEN`] characters, in a wiped holder), and its S256
/// `code_challenge`, base64url-no-pad of the verifier's SHA-256 through the host's `digest`.
///
/// # Errors
/// FAILED F_UNAVAILABLE when the host's DRBG or digest fails: a login is never begun on a fallback.
pub(crate) fn pkce_pair<I: Io>(io: &I) -> Result<(SecureVec, String), Fail> {
    let mut octets = SecureVec::zeroed(VERIFIER_OCTETS);
    if io.random_into(&mut octets).is_err() {
        io.log(
            level::WARN,
            0,
            "the host's random generator failed; no PKCE verifier drawn, login not begun",
        );
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the host's random generator failed",
        ));
    }
    let mut verifier = SecureVec::zeroed(VERIFIER_LEN);
    let written = URL_SAFE_NO_PAD
        .encode_slice(octets.as_slice(), &mut verifier)
        .map_err(|_| {
            Fail::failed_because(failed::F_INTERNAL, "the PKCE verifier did not encode")
        })?;
    drop(octets);
    if written != VERIFIER_LEN {
        return Err(Fail::failed_because(
            failed::F_INTERNAL,
            "the PKCE verifier did not encode",
        ));
    }
    let Ok(digest) = io.digest(Hash::Sha256, verifier.as_slice()) else {
        io.log(
            level::WARN,
            0,
            "the host's SHA-256 digest failed; no PKCE challenge, login not begun",
        );
        return Err(Fail::failed_because(
            failed::F_UNAVAILABLE,
            "the host's digest failed",
        ));
    };
    let challenge = busbar_plugin_sdk::codec::base64url_encode(digest.as_slice());
    Ok((verifier, challenge))
}

/// The STATE BEGIN answers, in this plugin's layout (module docs): the issuer's length (2 bytes, big-endian), the
/// issuer, then the verifier.
///
/// # Errors
/// FAILED F_INTERNAL for an issuer longer than the length prefix can state.
fn state_of(issuer: &str, verifier: &[u8]) -> Result<SecureVec, Fail> {
    let issuer = issuer.as_bytes();
    let len = u16::try_from(issuer.len()).map_err(|_| {
        Fail::failed_because(
            failed::F_INTERNAL,
            "the configured issuer is too long for the login state",
        )
    })?;
    let mut state = SecureVec::zeroed(STATE_ISSUER_LEN + issuer.len() + verifier.len());
    let (prefix, rest) = state.split_at_mut(STATE_ISSUER_LEN);
    prefix.copy_from_slice(&len.to_be_bytes());
    let (named, tail) = rest.split_at_mut(issuer.len());
    named.copy_from_slice(issuer);
    tail.copy_from_slice(verifier);
    Ok(state)
}

/// The issuer and the `code_verifier` a STATE in this plugin's layout holds; `None` for bytes in any other shape
/// (no length prefix, a prefix past the end, or a tail that is not one [`VERIFIER_LEN`]-character base64url
/// verifier).
pub(crate) fn split_state(state: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = state.split_first_chunk::<STATE_ISSUER_LEN>()?;
    let (issuer, verifier) = rest.split_at_checked(usize::from(u16::from_be_bytes(*len)))?;
    let well_formed = verifier.len() == VERIFIER_LEN
        && verifier
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    well_formed.then_some((issuer, verifier))
}

async fn complete<I: Io>(io: &I, provider: &Provider, input: Complete) -> Result<Outcome, Fail> {
    if input.connect {
        return Err(not_a_connection());
    }
    let cfg = provider.config();
    let Some(nonce) = input.nonce.as_deref().filter(|n| !n.is_empty()) else {
        io.log(
            level::WARN,
            0,
            "the login's COMPLETE carries no nonce; login refused",
        );
        return Err(security("the login carries no nonce"));
    };
    // The verifier comes from the STATE BEGIN answered, never from core: no STATE, one in another layout or one
    // without a verifier is a failed state check, as is one begun for another issuer.
    let Some((issuer, verifier)) = input.state.as_deref().and_then(split_state) else {
        io.log(
            level::WARN,
            0,
            "the login's state carries no PKCE verifier in this plugin's layout; login refused",
        );
        return Err(security("the login's state does not parse"));
    };
    if issuer != cfg.issuer.as_bytes() {
        return Err(security("the login was begun for another issuer"));
    }
    let verifier =
        std::str::from_utf8(verifier).map_err(|_| security("the login's state does not parse"))?;
    let query = input.callback_query.as_deref().unwrap_or_default();
    let query =
        std::str::from_utf8(query).map_err(|_| invalid("the callback query is not UTF-8"))?;
    if let Some(error) = query_value(query, "error").filter(|e| !e.is_empty()) {
        let code = CALLBACK_ERRORS
            .iter()
            .copied()
            .find(|code| code.as_bytes() == error.as_slice())
            .unwrap_or("an unrecognized error");
        let (log_level, failure) = if matches!(code, "server_error" | "temporarily_unavailable") {
            (
                level::WARN,
                Fail::failed_because(
                    failed::F_UPSTREAM,
                    "the authorization endpoint is unavailable",
                ),
            )
        } else {
            (
                level::INFO,
                Fail::refused_because(refused::R_DENIED, "the provider declined the login"),
            )
        };
        io.log(
            log_level,
            0,
            &format!("the authorization endpoint reported {code}"),
        );
        return Err(failure);
    }
    let (Some(code), Some(redirect_uri)) = (
        query_value(query, "code").filter(|c| !c.is_empty()),
        input.redirect_uri.as_deref(),
    ) else {
        io.log(
            level::INFO,
            0,
            "the callback lacks a code or a redirect_uri the token exchange needs; login declined",
        );
        return Err(invalid("the callback lacks what the token exchange needs"));
    };
    drop(input.callback_query);
    let code_text =
        std::str::from_utf8(&code).map_err(|_| invalid("the callback code is not UTF-8"))?;
    let mut token_url = token_endpoint_for_login(io, provider).await?;
    let secret: Option<SecureVec> = match cfg.secret() {
        Some(handle) => {
            let value = io.secret(handle).await?;
            // An empty secret is none (core lends an empty one for a provider with no client secret).
            if value.is_empty() {
                None
            } else {
                Some(value)
            }
        }
        None => None,
    };
    let secret_text = secret
        .as_deref()
        .map(std::str::from_utf8)
        .transpose()
        .map_err(|_| Fail::failed_because(failed::F_INTERNAL, "the client secret is not UTF-8"))?;
    let form = Form::new()
        .pair("grant_type", "authorization_code")
        .pair("code", code_text)
        .pair("redirect_uri", redirect_uri)
        .pair("code_verifier", verifier)
        .pair("client_id", cfg.client_id());
    let form = match secret_text {
        Some(secret) => form.pair("client_secret", secret),
        None => form,
    };
    // The encoded form owns the bytes needed for the POST. Release the spent inputs
    // before the network wait and any later JWKS retry.
    drop(code);
    drop(input.state);
    drop(secret);
    // A secret Need can suspend this login while a refresh changes its discovered endpoint.
    if cfg.secret().is_some() && cfg.token_endpoint.is_none() {
        token_url = token_endpoint_for_login(io, provider).await?;
    }
    let call = Call {
        method: "POST",
        url: &token_url,
        headers: FORM_HEADERS,
        body: form.bytes(),
        max_body: MAX_BODY,
        trust: cfg.trust(),
        cert: None,
        // G4-PRIVATE-IDP: the operator-infrastructure class at an origin the operator wrote, else 1.5.5's DEFAULT.
        egress: cfg.egress_for(&token_url, egress::DEFAULT),
    };
    let answer = io.call(&call).await.map_err(|e| {
        provider
            .reports()
            .unreached(io, e, Endpoint::Token, &token_url)
    })?;
    drop(form);
    if !(200..300).contains(&answer.status) {
        return Err(refused_exchange(io, &answer));
    }
    let id_token =
        id_token_of(&answer.body).map_err(|fail| with_retry_after(fail, &answer, io.now_s()))?;
    let id_token_text = std::str::from_utf8(&id_token).map_err(|_| {
        Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint's id_token is not UTF-8",
        )
    })?;
    let bound = nonce_binds(id_token_text, nonce).ok_or_else(|| {
        with_retry_after(
            Fail::failed_because(
                failed::F_PROTOCOL,
                "the token endpoint returned an unreadable ID token payload",
            ),
            &answer,
            io.now_s(),
        )
    })?;
    drop(answer);
    if !bound {
        io.log(
            level::WARN,
            0,
            "the provider's id_token does not carry this login's nonce; login refused",
        );
        return Err(security("the id_token does not carry this login's nonce"));
    }
    let verifier = Verifier::for_id_token(&cfg.issuer, cfg.client_id(), cfg.role_claim())
        .with_subject_claim(cfg.subject_claim());
    let held = provider.keys();
    let mut verdict = judge(io, held.as_deref(), &verifier, id_token_text, io.now_s())?;
    if verdict == Verdict::KeysStale {
        let keys = provider.login_keys(io, held).await?;
        verdict = judge(io, keys.as_deref(), &verifier, id_token_text, io.now_s())?;
    }
    match verdict {
        Verdict::Identity(identity) => {
            if identity.unreadable_groups {
                io.log(level::WARN, 0, crate::claims::UNREADABLE_GROUPS);
            }
            Ok(Outcome::Admit(identity))
        }
        Verdict::NotMine(why) => {
            io.log(
                level::WARN,
                0,
                &format!("the provider's id_token is not accepted: {why}"),
            );
            Err(security("the id_token does not name the configured issuer"))
        }
        Verdict::Rejected { why, .. } => {
            io.log(level::INFO, 0, &format!("the id_token is rejected: {why}"));
            Err(Fail::refused_because(
                refused::R_DENIED,
                "the id_token is rejected",
            ))
        }
        Verdict::KeysStale => {
            io.log(
                level::INFO,
                0,
                "the provider's key set has no unambiguous signing key for the id_token",
            );
            Err(Fail::refused_because(
                refused::R_DENIED,
                "the provider could not select a signing key for the id_token",
            ))
        }
    }
}

async fn token_endpoint_for_login<I: Io>(io: &I, provider: &Provider) -> Result<String, Fail> {
    provider
        .token_endpoint(io)
        .await?
        .ok_or_else(|| missing_token_endpoint(io))
}

fn missing_token_endpoint<I: Io>(io: &I) -> Fail {
    io.log(
        level::WARN,
        0,
        "no token_endpoint is configured and the discovery document names no usable one; login unavailable",
    );
    Fail::failed_because(
        failed::F_UNAVAILABLE,
        "no token_endpoint is configured or discovered",
    )
}

/// What a non-2xx token answer is: a 400 or 401 carrying an RFC 6749 §5.2 error code is the provider declining the
/// login (REFUSED); anything else is the provider not serving (FAILED, with its Retry-After).
fn refused_exchange<I: Io>(io: &I, answer: &crate::io::Answer) -> Fail {
    if matches!(answer.status, 400 | 401) {
        if let Some(code) = oauth_error(&answer.body) {
            if matches!(code, "invalid_client" | "unauthorized_client") {
                io.log(
                    level::WARN,
                    0,
                    &format!(
                        "the token endpoint refused this client ({code}; check client_id and the client secret); login declined"
                    ),
                );
            } else {
                io.log(
                    level::INFO,
                    0,
                    &format!(
                        "the token endpoint refused the login's code ({code}); login declined"
                    ),
                );
            }
            return Fail::refused_because(
                refused::R_DENIED,
                "the token endpoint declined the exchange",
            );
        }
    }
    io.log(
        level::WARN,
        0,
        &format!(
            "the token endpoint answered HTTP {}; login refused as an outage",
            answer.status
        ),
    );
    outage(Endpoint::Token, answer, None, io.now_s())
}

/// The RFC 6749 §5.2 error a token-endpoint `body` carries: the allow-listed code; `None` for any other string, or
/// a body that is not a JSON object with a string `error`.
fn oauth_error(body: &[u8]) -> Option<&'static str> {
    let mut decoded = SecureVec::zeroed(body.len());
    let value = Fields::read(body, &mut decoded).ok()?;
    let code = value.string("error")?;
    OAUTH_ERRORS.iter().find(|c| ***c == *code).copied()
}

/// The `id_token` of a successful token answer, in a wiped holder.
fn id_token_of(body: &[u8]) -> Result<SecureVec, Fail> {
    let mut decoded = SecureVec::zeroed(body.len());
    let value = Fields::read(body, &mut decoded).map_err(|_| {
        Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint's answer is not a JSON document",
        )
    })?;
    if !value.is_object() {
        return Err(Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint's answer is not a JSON object",
        ));
    }
    match value.get("id_token") {
        None => Err(Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint's answer carries no id_token",
        )),
        Some(v) if v.kind() == sonic_rs::JsonType::Null => Err(Fail::failed_because(
            failed::F_PROTOCOL,
            "the token endpoint's answer carries no id_token",
        )),
        Some(v) => match credential_json::string(v) {
            Some(token) => Ok(token.into_wiped()),
            None => Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the token endpoint's id_token is not a string",
            )),
        },
    }
}

/// The nonce binding: `Some(true)` when the id_token's (unverified) payload names `nonce` as its `nonce` claim, compared
/// in constant time. The binding is checked before the signature only because it is cheap; the signature check
/// then covers the claim. An unreadable compact payload or claims object yields `None`.
pub(crate) fn nonce_binds(id_token: &str, nonce: &str) -> Option<bool> {
    let payload = jwt::payload(id_token)?;
    let mut decoded = SecureVec::zeroed(payload.len());
    let claims = Fields::read_jwt(&payload, &mut decoded).ok()?;
    claims.is_object().then(|| {
        !nonce.is_empty()
            && claims
                .string("nonce")
                .is_some_and(|claimed| ct_eq(claimed.as_bytes(), nonce.as_bytes()))
    })
}

/// The space-delimited `scope` value: always `openid` first, then the configured scopes and the login's `extra`
/// ones, deduped (each entry as given). A blank entry is left out: a scope-token is never empty (RFC 6749 §3.3).
pub(crate) fn scope_value(configured: &[String], extra: &[&str]) -> String {
    let mut scopes = String::from("openid");
    let mut seen = std::collections::HashSet::new();
    for s in configured
        .iter()
        .map(String::as_str)
        .chain(extra.iter().copied())
    {
        if s != "openid" && !s.trim().is_empty() && seen.insert(s) {
            scopes.push(' ');
            scopes.push_str(s);
        }
    }
    scopes
}

/// The OAuth authorization-code request URL at a validated, fragment-free `endpoint`. The generated parameters
/// replace any values for the same names in the endpoint query. All other parameters retain their original encoding.
pub(crate) fn authorize_url(
    endpoint: &str,
    client_id: &str,
    scope: &str,
    redirect_uri: &str,
    state: &str,
    code_challenge: &str,
    nonce: &str,
) -> Result<String, Fail> {
    // Serialize the absolute URL the settings/discovery validator understood.
    // Browsers can resolve a raw spelling without the authority slashes as a relative reference.
    let parsed = url::Url::parse(endpoint).map_err(|_| {
        Fail::failed_because(
            failed::F_PROTOCOL,
            "the authorization endpoint is not a URL",
        )
    })?;
    let endpoint = parsed.as_str();
    let fields = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("scope", scope),
        ("state", state),
        ("code_challenge", code_challenge),
        ("code_challenge_method", "S256"),
        ("nonce", nonce),
    ];
    let (base, existing_query) = endpoint.split_once('?').unwrap_or((endpoint, ""));
    let mut url = String::from(base);
    url.push('?');
    for pair in existing_query.split('&') {
        let Some((name, _)) = url::form_urlencoded::parse(pair.as_bytes()).next() else {
            continue;
        };
        if !fields.iter().any(|(field, _)| *field == name.as_ref()) {
            url.push_str(pair);
            url.push('&');
        }
    }

    let mut query = Form::new();
    for (name, value) in fields {
        query = query.pair(name, value);
    }
    url.push_str(&query.into_query());
    Ok(url)
}

#[cfg(test)]
#[path = "tests/login_json_contract.rs"]
mod json_contract;
