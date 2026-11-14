// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The module's way out, through the host (no plugin opens a socket, dials, binds or does TLS).

use std::fmt::Display;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::task::Poll;
use std::time::{Duration, Instant};

use busbar_contract::abi::host::conn::connector::{
    Need, DIRECTION_OUTBOUND, EGRESS_DEFAULT, EGRESS_OPEN_WEB, KEEP_NAMED,
};
use busbar_contract::abi::mechanism::call::{AbiStr, Blob};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::conn::{ConnFailure, Host};
use busbar_contract::abi::sdk::cred::FormBody;
use busbar_contract::abi::sdk::door::abi_str;
use busbar_contract::abi::sdk::exchange::{
    exchange, Exchange, ExchangeResponse, Request, REPLY_OVER_BOUND,
};
use busbar_contract::abi::sdk::net::{
    extract_normalized_host, host_is_private_or_loopback, scheme_is,
};
use busbar_contract::auth::LoginHttpResponse;

/// Upper bound on a JWKS or discovery document ([`MAX_TOKEN_BYTES`] bounds a token answer).
pub const MAX_JWKS_BYTES: usize = 1024 * 1024;

/// Upper bound on a token endpoint's answer: a token response is a few KiB of JSON.
pub const MAX_TOKEN_BYTES: usize = 256 * 1024;

/// The most bytes of an answer read on `need`: [`MAX_TOKEN_BYTES`] for the token exchange,
/// [`MAX_JWKS_BYTES`] for discovery and the JWKS.
pub const fn reply_cap(need: u32) -> usize {
    if need == NEED_TOKEN {
        MAX_TOKEN_BYTES
    } else {
        MAX_JWKS_BYTES
    }
}

/// The bound on one request, milliseconds: 10s. Generous enough for a cold
/// DNS + TLS handshake to a public IdP, short enough that a hung endpoint cannot hold an op.
pub const FETCH_TIMEOUT_MS: u64 = 10_000;

/// The need the discovery document is fetched on (its index in [`NEEDS`], anchored set).
pub const NEED_DISCOVERY: u32 = 0;
/// The need the JWKS is fetched on (anchored set).
pub const NEED_JWKS: u32 = 1;
/// The need the login's token exchange is made on (anchored set).
pub const NEED_TOKEN: u32 = 2;
/// Where the PUBLIC set starts in [`NEEDS`]: its needs are the anchored set's, in the same order,
/// at this offset.
pub const PUBLIC: u32 = 3;

/// The setting the discovery need's target comes from (a config path the host reads).
const ISSUER_PATH: &str = "settings.issuer";
/// The setting every need's extra trusted root comes from.
const CA_CERT_PATH: &str = "settings.ca_cert_pem";

/// The egress class of the discovery and JWKS needs: `open-web`, over TLS only, a private, loopback
/// or link-local address refused unless `advanced.allow_destinations` names it, cloud metadata
/// refused.
pub const DOCUMENT_CLASS: u32 = EGRESS_OPEN_WEB;

/// The egress class of the token exchange's need: the connector's default class, a private,
/// loopback or link-local address refused unless `advanced.allow_destinations` names it, cloud
/// metadata refused, the scheme the target's own.
pub const TOKEN_CLASS: u32 = EGRESS_DEFAULT;

/// The response head fields every need keeps (KEEP_NAMED): a provider's `Retry-After`, the hint a
/// login outage carries ([`HostIo::retry_after_secs`]). No other response header is read.
const KEEP_RESPONSE: &[AbiStr] = &[abi_str("retry-after")];

/// One outbound need over the `http` transport (the scheme the http framer claims) in `class`,
/// trusting the root `trust_from` names beside the public roots (`ABSENT`: the public roots only).
const fn need(class: u32, target_from: AbiStr, trust_from: AbiStr) -> Need {
    Need {
        direction: DIRECTION_OUTBOUND,
        egress_class: class,
        transport: abi_str("http"),
        auth: AbiStr::ABSENT,
        target_from,
        trust_from,
        details: Blob::ABSENT,
        keep_response_headers: KEEP_RESPONSE.as_ptr(),
        keep_response_headers_len: KEEP_RESPONSE.len(),
        timeout_ms: FETCH_TIMEOUT_MS,
        keep_mode: KEEP_NAMED,
        _reserved: 0,
        deny_response_headers: std::ptr::null(),
        deny_response_headers_len: 0,
    }
}

/// THE NEEDS, in index order: the ANCHORED set (trusting `ca_cert_pem`), then the PUBLIC set
/// (from [`PUBLIC`] on, the public roots only); each set is discovery (pinned to the `issuer`
/// setting's target), the JWKS and the token endpoint (named per request).
pub const NEEDS: &[Need] = &[
    need(DOCUMENT_CLASS, abi_str(ISSUER_PATH), abi_str(CA_CERT_PATH)),
    need(DOCUMENT_CLASS, AbiStr::ABSENT, abi_str(CA_CERT_PATH)),
    need(TOKEN_CLASS, AbiStr::ABSENT, abi_str(CA_CERT_PATH)),
    need(DOCUMENT_CLASS, abi_str(ISSUER_PATH), AbiStr::ABSENT),
    need(DOCUMENT_CLASS, AbiStr::ABSENT, AbiStr::ABSENT),
    need(TOKEN_CLASS, AbiStr::ABSENT, AbiStr::ABSENT),
];

/// The need index `need` (an anchored-set index) goes out on: itself for a module that trusts an
/// operator CA, its public twin for one that does not.
pub const fn on(need: u32, anchored: bool) -> u32 {
    if anchored {
        need
    } else {
        need + PUBLIC
    }
}

/// Which document a GET fetches, so which need it goes out on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doc {
    /// The issuer's OIDC discovery document.
    Discovery,
    /// The JWKS.
    Jwks,
}

impl Doc {
    const fn need(self) -> u32 {
        match self {
            Self::Discovery => NEED_DISCOVERY,
            Self::Jwks => NEED_JWKS,
        }
    }
}

/// THE MODULE'S I/O SEAM: one request, answered `Pending` while it is in flight and asked again
/// (same request, same order) when the op re-enters. The door implements it over the host's
/// connector ([`HostIo`]); tests answer from a script.
pub trait Fetch {
    /// The op making the requests: the owner of any fetch it claims. `None` when the call runs on
    /// no ticket, which may not pend, so may neither fetch nor wait.
    fn caller(&self) -> Option<Ticket>;

    /// GET `doc` at `url`: the body of a 2xx answer, or the error text ([`document`],
    /// [`failed`]).
    fn get(&mut self, doc: Doc, url: &str) -> Poll<Result<String, String>>;

    /// Whether this op has an exchange of its own in flight to a URL other than `url`: it must
    /// carry that one on before it makes another request.
    fn busy_elsewhere(&self, url: &str) -> bool {
        let _ = url;
        false
    }

    /// A request to `url` this op would have to make, or wait on, but cannot: it runs on no ticket
    /// and may not pend. Answers the error the op reports (the prefix, then why).
    fn cannot_pend(&mut self, url: &str) -> String {
        failed(url, ConnFailure::NoTicket)
    }

    /// Wake the ops `waiters` names: they answered PENDING waiting on a fetch this caller made,
    /// which has now landed. A host-backed `Fetch` wakes each ticket through the host; the default
    /// wakes nothing.
    fn wake(&self, waiters: &[Ticket]) {
        let _ = waiters;
    }

    /// A request this op would make was REFUSED, `why` naming the host and the rule ([`refusal`]):
    /// the module's own refusal or the host's. A host-backed `Fetch` keeps it for the door to raise
    /// as the declared diagnostic the host audits; the default keeps nothing.
    fn refused(&mut self, why: &str) {
        let _ = why;
    }

    /// The login token exchange, made by the plugin itself (an IdP login holds its own client
    /// secret and makes its own token exchange): `form` POSTed to `url` ([`post_exchange`]). The
    /// answer is the status and the body, whatever the status; a request that got no answer is
    /// `Err`.
    fn post(&mut self, url: &str, form: &FormBody) -> Poll<Result<LoginHttpResponse, String>>;
}

/// Whether a request on `need` may go to `url` in plaintext: never for discovery or the JWKS; for
/// the token exchange only when the URL's host is private or loopback (https for public hosts).
pub fn plaintext_allowed(need: u32, url: &str) -> bool {
    need == NEED_TOKEN
        && scheme_is(url, "http")
        && extract_normalized_host(url).is_some_and(|h| host_is_private_or_loopback(&h))
}

/// The words every refused IdP destination starts with: what the door finds a refusal by.
pub const REFUSED: &str = "oidc: IdP destination refused";

/// THE REFUSAL'S WORDS: the fixed prefix, the URL's host and the rule. Never the URL's path or query
/// (a discovered URL is remote input, and a URL may carry a tenant or a token in either).
pub fn refusal(host: &str, rule: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal text is built only for a refused destination"
    )]
    let words = format!("{REFUSED}: host '{}' {rule}", crate::untrusted(host));
    words
}

/// The host `url` names, as the URL client reads it (brackets kept on an IPv6 literal); `?` when it
/// names none.
pub fn host_of(url: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the host is copied out only to word a refusal"
    )]
    let host = url::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_else(|| "?".to_string());
    host
}

/// The rule the destination guard holds an IdP dial to, as a refusal names it.
const GUARD_RULE: &str = "was refused by the destination guard: an identity provider on a \
     private, loopback, link-local, CGNAT or unique-local address is refused unless \
     advanced.allow_destinations names it, and cloud metadata is refused always";

/// The words of the destination guard's refusal of a request to `url` (the connector answered
/// REFUSED): its host and the guard's rule, never its path or query.
pub fn guard_refusal(url: &str) -> String {
    refusal(&host_of(url), GUARD_RULE)
}

/// `url` as an error or a log line names it: userinfo removed, then the existing untrusted-string
/// display policy escapes and caps it.
pub fn shown(url: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the url is copied out only to word an error or a log line"
    )]
    let scrubbed = match url::Url::parse(url) {
        Ok(mut u) if !u.username().is_empty() || u.password().is_some() => {
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Ok(_) => url.to_string(),

        Err(_) => match url.split_once("://") {
            Some((scheme, rest)) => {
                let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
                match rest[..end].rfind('@') {
                    Some(at) => format!("{scheme}://{}", &rest[at + 1..]),
                    None => url.to_string(),
                }
            }
            None => url.to_string(),
        },
    };
    crate::untrusted(&scrubbed)
}

/// A request to `url` that got no answer: a fixed prefix, then why.
pub fn failed(url: &str, why: impl Display) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the text is built only for a request that got no answer"
    )]
    let words = format!("request to {} failed: {why}", shown(url));
    words
}

/// A GET's answer as the document it carries: a non-2xx status is refused naming the status as
/// the HTTP client prints it (`404 Not Found`), then the body is capped to
/// the JWKS reply limit.
#[cfg(test)]
pub fn document(url: &str, status: u16, body: Vec<u8>) -> Result<String, String> {
    document_for(NEED_JWKS, url, status, body)
}

fn document_for(need: u32, url: &str, status: u16, body: Vec<u8>) -> Result<String, String> {
    if !(200..300).contains(&status) {
        return Err(refused_status(url, status));
    }
    capped_for(need, url, body, reply_cap(need))
}

/// The text for a non-2xx `status` from `url`.
fn refused_status(url: &str, status: u16) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the text is built only for a refused status"
    )]
    let words = {
        let shown = http::StatusCode::from_u16(status)
            .map_or_else(|_| status.to_string(), |s| s.to_string());
        format!("{} returned HTTP {shown}", self::shown(url))
    };
    words
}

/// The text for a body past `cap` bytes.
fn over_cap(need: u32, url: &str, cap: usize) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the text is built only for an over-cap body"
    )]
    let words = format!(
        "{} {} body exceeds the {cap}-byte cap",
        shown(url),
        body_name(need)
    );
    words
}

fn body_name(need: u32) -> &'static str {
    match need {
        NEED_DISCOVERY => "discovery",
        NEED_TOKEN => "token response",
        _ => "JWKS",
    }
}

/// The text for a body that is not UTF-8.
fn not_utf8(need: u32, url: &str) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the text is built only for a body that is not UTF-8"
    )]
    let words = format!("{} {} body is not UTF-8", shown(url), body_name(need));
    words
}

/// `body` as text, refusing anything over `cap` bytes or not UTF-8.
fn capped_for(need: u32, url: &str, body: Vec<u8>, cap: usize) -> Result<String, String> {
    if need == NEED_TOKEN {
        let mut body = zeroize::Zeroizing::new(body);
        if body.len() > cap {
            return Err(over_cap(need, url, cap));
        }
        // The text is the held buffer itself, moved out: no second copy of the token is made.
        return match String::from_utf8(std::mem::take(&mut *body)) {
            Ok(text) => Ok(text),
            Err(refused) => {
                drop(zeroize::Zeroizing::new(refused.into_bytes()));
                Err(not_utf8(need, url))
            }
        };
    }
    if body.len() > cap {
        return Err(over_cap(need, url, cap));
    }
    String::from_utf8(body).map_err(|_| not_utf8(need, url))
}

/// What an in-flight exchange is matched to its url by: the url's hash under the process's one
/// random seed, so parking an exchange across PENDING copies no text.
fn url_key(url: &str) -> u64 {
    static SEED: OnceLock<foldhash::fast::RandomState> = OnceLock::new();
    SEED.get_or_init(foldhash::fast::RandomState::default)
        .hash_one(url)
}

/// The process's one `Instant`, taken once; every reading after it is the host's clock.
static BASE: OnceLock<Instant> = OnceLock::new();
/// The host's monotonic reading at the first successful read, nanoseconds.
static FIRST_NS: OnceLock<u64> = OnceLock::new();
/// The latest offset from [`FIRST_NS`] read, nanoseconds: what an unreadable clock answers.
static LAST_OFFSET_NS: AtomicU64 = AtomicU64::new(0);

/// An `Instant` for the host's monotonic reading `mono_ns` (`None`: the clock could not be read,
/// which answers the latest reading again). The host's clock is the kernel's one clock; the plugin
/// reads no clock of its own, it places the host's reading on one `Instant` base.
pub(crate) fn instant_of(mono_ns: Option<u64>) -> Instant {
    let base = match BASE.get() {
        Some(base) => *base,
        None => {
            #[expect(
                clippy::disallowed_methods,
                reason = "boot: the process's one Instant is taken once, on first use; every later reading is the host's"
            )]
            let first = Instant::now();
            *BASE.get_or_init(|| first)
        }
    };
    let offset = match mono_ns {
        Some(ns) => {
            let offset = ns.saturating_sub(*FIRST_NS.get_or_init(|| ns));
            LAST_OFFSET_NS.fetch_max(offset, Ordering::Relaxed);
            offset
        }
        None => LAST_OFFSET_NS.load(Ordering::Relaxed),
    };
    base.checked_add(Duration::from_nanos(offset))
        .unwrap_or(base)
}

/// A byte string an outbound request owns: the contract's `Request` holds owned bytes.
fn owned(bytes: &[u8]) -> Vec<u8> {
    #[expect(
        clippy::disallowed_methods,
        reason = "config: an outbound request is built once per key-set or discovery refresh and owns its bytes"
    )]
    let copy = bytes.to_vec();
    copy
}

/// The path and query a request to `url` names.
fn head_target(url: &url::Url) -> Vec<u8> {
    let target = &url[url::Position::BeforePath..url::Position::AfterQuery];
    owned(target.as_bytes())
}

/// The GET of `url`.
pub fn get_request(url: &url::Url) -> Request {
    Request {
        method: owned(b"GET"),
        target: head_target(url),
        fields: vec![(owned(b"accept"), owned(b"*/*"))],
        body: Vec::new(),
        timeout_ms: FETCH_TIMEOUT_MS,
    }
}

/// The token exchange to `url`: a POST of `form`, which the SDK encodes into the body (the
/// sealed client secret written there and nowhere else, wiped with the request), the form's
/// content-type then the client's `accept`.
pub fn post_exchange(url: &url::Url, form: &FormBody) -> Result<Exchange, ConnFailure> {
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the text is built only for a form that cannot be encoded"
    )]
    let body = form
        .encoded()
        .map_err(|e| ConnFailure::Failed(e.to_string()))?;
    let request = Request {
        method: owned(b"POST"),
        target: head_target(url),
        fields: vec![
            (
                owned(b"content-type"),
                owned(b"application/x-www-form-urlencoded"),
            ),
            (owned(b"accept"), owned(b"*/*")),
        ],
        body: Vec::new(),
        timeout_ms: FETCH_TIMEOUT_MS,
    };
    Exchange::request_with(request, Vec::new(), Some(body))
}

/// What an op parks of its requests across PENDING: the handles its finished exchanges issued, and
/// the exchange in flight (with the URL it fetches).
///
/// Its `Debug` names nothing it holds: an exchange in flight carries the token request.
#[derive(Default)]
pub struct IoState {
    issued: u32,
    current: Option<(u64, Exchange)>,
    /// The last response's provider retry hint, retained with the op across PENDING.
    retry_after_secs: Option<u64>,
}

impl IoState {
    /// A new exchange after a completed short answer uses unused handles in the same op epoch.
    pub(crate) fn following(issued: u32) -> Self {
        Self {
            issued,
            ..Self::default()
        }
    }
}

impl std::fmt::Debug for IoState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IoState").finish_non_exhaustive()
    }
}

/// [`Fetch`] over the host's connector, for ONE entry of one op on `ticket`. Its `Debug` names
/// nothing it holds ([`IoState`]).
pub struct HostIo<'h> {
    host: Option<&'h Host<busbar_contract::plugin::markers::AuthKind>>,
    ticket: Ticket,
    state: IoState,
    anchored: bool,
    wanted: bool,
    refusals: Vec<String>,
}

impl std::fmt::Debug for HostIo<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostIo").finish_non_exhaustive()
    }
}

impl<'h> HostIo<'h> {
    /// The op's requests on `ticket` through `host`'s connector, resumed from `state`, on the
    /// ANCHORED needs when the module's settings name a `ca_cert_pem` (`anchored`), else on the
    /// PUBLIC ones.
    pub fn new(
        host: Option<&'h Host<busbar_contract::plugin::markers::AuthKind>>,
        ticket: Ticket,
        state: IoState,
        anchored: bool,
    ) -> Self {
        Self {
            host,
            ticket,
            state,
            anchored,
            wanted: false,
            refusals: Vec::new(),
        }
    }

    /// The refusals this op met ([`Fetch::refused`]), taken: the door raises each it has not yet
    /// raised as its declared diagnostic.
    pub fn take_refusals(&mut self) -> Vec<String> {
        std::mem::take(&mut self.refusals)
    }

    /// The host's wall clock, unix seconds (`clock.now`), the time a
    /// login's id_token expiry is judged at; a clock the host cannot answer, or one below the
    /// sanity floor, fails CLOSED (`i64::MAX`).
    #[must_use]
    pub fn wall_now(&self) -> i64 {
        let read = self.host.map(|h| h.connector(self.ticket).clock_now());
        let secs = match read {
            Some(Poll::Ready(Ok(r))) => {
                i64::try_from(r.wall_ns / 1_000_000_000).unwrap_or(i64::MAX)
            }
            _ => i64::MAX,
        };
        crate::clock_or_fail_closed(secs)
    }

    /// The op's one shared-clock reading as an `Instant`: the host's monotonic clock
    /// (`clock.now`) placed on the process's one base ([`instant_of`]). A clock the host cannot answer
    /// repeats the latest reading.
    #[must_use]
    pub fn instant(&self) -> Instant {
        let mono_ns = self
            .host
            .and_then(|h| match h.connector(self.ticket).clock_now() {
                Poll::Ready(Ok(reading)) => Some(reading.mono_ns),
                _ => None,
            });
        instant_of(mono_ns)
    }

    /// Whether the op asked for a request it could not wait on (it runs on no ticket): whatever it
    /// answered without that request is not its verdict, and the host should ask again on a ticket.
    pub fn wanted_io(&self) -> bool {
        self.wanted
    }

    /// Whether the op resumed with an exchange of its own still in flight: it must carry that
    /// fetch on (and settle the flight it claimed) before it answers.
    pub fn in_flight(&self) -> bool {
        self.state.current.is_some()
    }

    /// The provider's last retry hint. A new request clears it, so one endpoint's hint cannot
    /// become the hint for a later endpoint that did not answer.
    pub(crate) fn retry_after_secs(&self) -> Option<u64> {
        self.state.retry_after_secs
    }

    /// The first unused completion handle after the exchanges this entry completed.
    pub(crate) fn issued(&self) -> u32 {
        self.state.issued
    }

    /// What to park across PENDING.
    pub fn into_state(self) -> IoState {
        self.state
    }

    /// The exchange `request` builds for `url`, on `need` (https; plain http only where
    /// [`plaintext_allowed`] admits it): resumed when it is the one in
    /// flight, else started.
    fn run(
        &mut self,
        need: u32,
        url: &str,
        request: impl FnOnce(&url::Url) -> Result<Exchange, ConnFailure>,
    ) -> Poll<Result<ExchangeResponse, String>> {
        if self.state.current.is_none() {
            self.state.retry_after_secs = None;
        }
        let parsed = match url::Url::parse(url) {
            Ok(u) => u,
            Err(e) => return Poll::Ready(Err(failed(url, e))),
        };

        if parsed.scheme() != "https" && !plaintext_allowed(need, url) {
            self.refusals.push(refusal(
                &host_of(url),
                "is named over plain http: an identity provider is reached over https (plain http \
                 only to a private or loopback token endpoint)",
            ));
            return Poll::Ready(Err(failed(url, "URL scheme is not allowed")));
        }
        let Some(host) = self.host else {
            return Poll::Ready(Err(failed(url, ConnFailure::Unarmed)));
        };

        if self.ticket.is_none() {
            return Poll::Ready(Err(Fetch::cannot_pend(self, url)));
        }
        let mut c = host.connector_from(self.ticket, self.state.issued);
        let mut ex = match self.state.current.take() {
            Some((at, ex)) if at == url_key(url) => ex,
            _ => match request(&parsed).map(|ex| ex.reply_limit(reply_cap(need))) {
                Ok(ex) => ex,
                Err(e) => return Poll::Ready(Err(failed(url, e))),
            },
        };
        match exchange(&mut c, &mut ex, on(need, self.anchored), Some(url)) {
            Poll::Pending => {
                self.state.current = Some((url_key(url), ex));
                Poll::Pending
            }
            Poll::Ready(r) => {
                self.state.issued = c.issued();
                let fields = match &r {
                    Ok(reply) => Some(reply.fields.as_slice()),
                    Err(_) => ex.reply_fields(),
                };
                self.state.retry_after_secs = fields.and_then(|fields| {
                    fields
                        .iter()
                        .filter(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
                        .find_map(|(_, value)| {
                            let wall = self.wall_now();
                            // An unreadable clock (`i64::MAX`, fail closed) cannot date an
                            // HTTP-date hint: only the delay-seconds form is taken then.
                            if wall == i64::MAX {
                                let v = value.trim_ascii();
                                if v.is_empty() || !v.iter().all(u8::is_ascii_digit) {
                                    return None;
                                }
                            }
                            let now = u64::try_from(wall).unwrap_or(u64::MAX);
                            busbar_contract::abi::auth::retry_after_secs(value, now)
                        })
                });
                if let Err(ConnFailure::Refused(_)) = &r {
                    self.refusals.push(guard_refusal(url));
                }
                Poll::Ready(r.map_err(|e| {
                    match e {
                        ConnFailure::Failed(why) if why == REPLY_OVER_BOUND => {
                            match ex
                                .head_status()
                                .filter(|s| need != NEED_TOKEN && !(200..300).contains(s))
                            {
                                Some(status) => refused_status(url, status),
                                None => over_cap(need, url, reply_cap(need)),
                            }
                        }
                        e => failed(url, e),
                    }
                }))
            }
        }
    }
}

impl Fetch for HostIo<'_> {
    fn busy_elsewhere(&self, url: &str) -> bool {
        self.state
            .current
            .as_ref()
            .is_some_and(|(at, _)| *at != url_key(url))
    }

    fn caller(&self) -> Option<Ticket> {
        (!self.ticket.is_none()).then_some(self.ticket)
    }

    fn cannot_pend(&mut self, url: &str) -> String {
        self.wanted = true;
        failed(url, ConnFailure::NoTicket)
    }

    fn refused(&mut self, why: &str) {
        #[expect(
            clippy::disallowed_methods,
            reason = "error: the refusal is kept, as text, only for a refused destination"
        )]
        let kept = why.to_string();
        self.refusals.push(kept);
    }

    fn wake(&self, waiters: &[Ticket]) {
        if let Some(host) = self.host {
            for t in waiters {
                host.wake(*t);
            }
        }
    }

    fn get(&mut self, doc: Doc, url: &str) -> Poll<Result<String, String>> {
        self.run(doc.need(), url, |u| Exchange::request(get_request(u)))
            .map(|r| r.and_then(|reply| document_for(doc.need(), url, reply.status, reply.body)))
    }

    fn post(&mut self, url: &str, form: &FormBody) -> Poll<Result<LoginHttpResponse, String>> {
        self.run(NEED_TOKEN, url, |u| post_exchange(u, form))
            .map(|r| {
                r.and_then(|reply| {
                    Ok(LoginHttpResponse {
                        status: reply.status,
                        body: capped_for(NEED_TOKEN, url, reply.body, reply_cap(NEED_TOKEN))?,
                    })
                })
            })
    }
}

#[cfg(test)]
#[path = "tests/fetch_tests.rs"]
mod tests;
