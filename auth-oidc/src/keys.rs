// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PROVIDER: what this instance holds of its identity provider between requests, and the two cold paths that
//! fill it: the issuer's discovery document (`<issuer>/.well-known/openid-configuration`) and its key set (JWKS).
//!
//! Both are fetched in `open` and again in `refresh` (core schedules it on `F_NEXT_REFRESH_S`, and once after a
//! KEYS_STALE verify), through the FETCH Need: never from `verify`, which is pure compute over the keys held here.
//! Core owns the single-flight, the rate limit and the failure window of a refresh (IF §8.3); this module keeps no
//! timer, no backoff, no ticket and no rate floor.
//!
//! The discovery document's own `issuer` must equal the issuer it was requested from (RFC 8414 §3.3).
//! A failed refresh keeps serving the keys already held. A browser login can fetch keys for its own retry.
//! Only `open` and core's `refresh` publish the keys used by subsequent requests.

use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, Weak};

use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::host::level;
use sonic_rs::{JsonValueTrait, Value};

use crate::claims::untrusted;
use crate::config::Config;
use crate::http::{
    outage, with_retry_after, Endpoint, Reports, JSON_HEADERS, JWKS_HEADERS, MAX_BODY,
};
use crate::io::{Call, Io};
use crate::jwks::{JwkSet, Parsed, VERIFIABLE};

/// The endpoints the issuer's discovery document names, as far as this plugin reads them.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct Discovered {
    /// The key-set URL.
    pub jwks_uri: Option<String>,
    /// Where the browser is sent to log in.
    pub authorization_endpoint: Option<String>,
    /// Where the authorization code is exchanged.
    pub token_endpoint: Option<String>,
}

/// Read a discovery document requested from `issuer`, and one note per login endpoint member it ignores.
///
/// Only the key-set URL can make the document unusable: `verify` depends on it. A browser-login member
/// (`authorization_endpoint`, `token_endpoint`) that is not a usable URL is left out with a note, as if the document
/// named none, so a provider whose login metadata is bad still serves bearer verification and no login is sent to
/// it.
///
/// # Errors
/// Text naming why the document is not usable (never echoing it): not a JSON object, an `issuer` that is not the
/// issuer asked, a `jwks_uri` that is not a URL string.
pub(crate) fn parse_discovery(
    body: &[u8],
    cfg: &Config,
) -> Result<(Discovered, Vec<String>), String> {
    let value: Value = sonic_rs::from_slice(body)
        .map_err(|_| String::from("the discovery document is not a JSON document"))?;
    if !value.is_object() {
        return Err(String::from("the discovery document is not a JSON object"));
    }
    match value.get("issuer").and_then(|v| v.as_str()) {
        Some(named) if named == cfg.issuer => {}
        Some(named) => {
            return Err(format!(
                "the discovery document names issuer '{}', not the configured one",
                untrusted(named)
            ))
        }
        None => return Err(String::from("the discovery document names no issuer")),
    }
    let member = |name: &str, configured: Option<&str>| -> Result<Option<String>, String> {
        if configured.is_some() {
            return Ok(None);
        }
        match value.get(name) {
            None => Ok(None),
            Some(v) => match v.as_str() {
                Some(url) => endpoint_url(name, url).map(|()| Some(url.to_owned())),
                None => Err(format!(
                    "the discovery document's {name} must be a URL string"
                )),
            },
        }
    };
    let mut notes = Vec::new();
    let mut login_member = |name: &str, configured: Option<&str>| {
        member(name, configured).unwrap_or_else(|why| {
            notes.push(why);
            None
        })
    };
    let authorization_endpoint = login_member(
        "authorization_endpoint",
        cfg.authorization_endpoint.as_deref(),
    );
    let token_endpoint = login_member("token_endpoint", cfg.token_endpoint.as_deref());
    let found = Discovered {
        jwks_uri: member("jwks_uri", cfg.jwks_url.as_deref())?,
        authorization_endpoint,
        token_endpoint,
    };
    Ok((found, notes))
}

/// Validate the HTTP(S) endpoint and apply HTTPS outside loopback to the browser redirect.
/// The host destination guard checks the addresses used for server-side requests.
fn endpoint_url(name: &str, url: &str) -> Result<(), String> {
    if url.trim() != url {
        return Err(format!(
            "the discovery document's {name} carries surrounding whitespace"
        ));
    }
    let parsed = url::Url::parse(url)
        .map_err(|_| format!("the discovery document's {name} is not a URL"))?;
    if url.chars().any(char::is_control)
        || (matches!(name, "authorization_endpoint" | "token_endpoint")
            && parsed.fragment().is_some())
    {
        return Err(format!(
            "the discovery document's {name} carries control characters or a fragment"
        ));
    }
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "the discovery document's {name} is not an http(s) URL"
        ));
    }
    // This endpoint goes to the browser. Only server-side FETCH requests pass the host guard.
    if name == "authorization_endpoint" && parsed.scheme() == "http" {
        let loopback = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(domain)) => {
                let name = domain.strip_suffix('.').unwrap_or(domain);
                name == "localhost" || name.ends_with(".localhost")
            }
            None => false,
        };
        if !loopback {
            return Err(String::from(
                "the discovered authorization endpoint must use HTTPS outside loopback",
            ));
        }
    }
    Ok(())
}

/// Published together when a refresh changes the source of the keys. Readers clone the relevant `Arc`s
/// and release the lock before verification or I/O.
#[derive(Default)]
struct Published {
    keys: Option<Arc<JwkSet>>,
    found: Option<Arc<Discovered>>,
}

/// Seconds between two "skipped keys" log lines; a provider that keeps publishing them is counted, not repeated.
const SKIP_LOG_INTERVAL_S: u64 = 300;

/// Rate limiter for the skipped-key log line.
#[derive(Default)]
pub(crate) struct SkipLog {
    /// Second of the last line written, 0 before the first.
    last_s: AtomicU64,
    /// Lines withheld since that one.
    suppressed: AtomicU64,
}

impl SkipLog {
    /// `Some(lines withheld since the last one)` when a line may be written at `now_s`, `None` when it is withheld.
    pub(crate) fn admit(&self, now_s: u64) -> Option<u64> {
        let last = self.last_s.load(Ordering::Relaxed);
        let due = last == 0 || now_s.saturating_sub(last) >= SKIP_LOG_INTERVAL_S;
        if due
            && self
                .last_s
                .compare_exchange(last, now_s.max(1), Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            return Some(self.suppressed.swap(0, Ordering::Relaxed));
        }
        self.suppressed.fetch_add(1, Ordering::Relaxed);
        None
    }
}

/// A provider-supplied name made safe for one log line: no control characters, at most 64 characters.
fn log_name(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).take(64).collect()
}

/// The log line for skipped keys: `kid` and `kty` only, never key material.
pub(crate) fn skip_line(parsed: &Parsed, suppressed: u64) -> String {
    let names: Vec<String> = parsed
        .skipped
        .iter()
        .map(|(kid, kty)| match kid.as_deref() {
            Some(id) => format!("kid={:?} kty={:?}", log_name(id), log_name(kty)),
            None => format!("kid=<absent> kty={:?}", log_name(kty)),
        })
        .collect();
    let accepted: Vec<&str> = VERIFIABLE.iter().map(|(kty, _)| *kty).collect();
    format!(
        "the key set carries {} keys of a type this plugin cannot verify (only {} are used) and they were skipped: {}; {suppressed} earlier notices withheld",
        parsed.unsupported,
        accepted.join(", "),
        names.join(", ")
    )
}

/// The next provider id: names one `Provider` for the life of the process, so a thread's remembered entry is never
/// taken for another provider's, whatever address either lives at.
static NEXT_PROVIDER: AtomicU64 = AtomicU64::new(1);

/// The counter a provider publishes its key sets behind, and the id its readers remember it by.
pub(crate) struct KeyEpoch {
    id: u64,
    generation: AtomicU64,
}

impl KeyEpoch {
    /// A new provider's epoch: a fresh id, generation zero.
    pub(crate) fn new() -> Self {
        Self {
            id: NEXT_PROVIDER.fetch_add(1, Ordering::Relaxed),
            generation: AtomicU64::new(0),
        }
    }

    /// Announce a publication. Called with the provider's write lock held, after the new set is in place.
    pub(crate) fn advance(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    /// The key set: this thread's remembered one when nothing was published since, else what `locked` reads.
    pub(crate) fn read(&self, locked: impl FnOnce() -> Option<Arc<JwkSet>>) -> Option<Arc<JwkSet>> {
        /// What one thread last read: the provider, its generation, and a weak view of the set.
        /// The cache must not keep a retired snapshot alive after publication or provider teardown.
        struct Seen {
            id: u64,
            generation: u64,
            keys: Option<Weak<JwkSet>>,
        }
        // Keep a few providers per thread so a chain can alternate issuers without locking.
        thread_local! {
            static SEEN: RefCell<[Option<Seen>; 4]> = const { RefCell::new([const { None }; 4]) };
        }
        // Loaded before the locked read: a publication in between only makes the next read look again.
        let generation = self.generation.load(Ordering::Acquire);
        SEEN.with(|seen| {
            let Ok(mut seen) = seen.try_borrow_mut() else {
                return locked();
            };
            let index = seen
                .iter()
                .position(|slot| slot.as_ref().is_some_and(|e| e.id == self.id));
            if let Some(entry) = index.and_then(|i| seen[i].as_ref()) {
                if entry.generation == generation {
                    match &entry.keys {
                        None => return None,
                        Some(keys) => {
                            if let Some(keys) = keys.upgrade() {
                                return Some(keys);
                            }
                        }
                    }
                }
            }
            let keys = locked();
            let slot = index.unwrap_or_else(|| {
                seen.rotate_right(1);
                0
            });
            seen[slot] = Some(Seen {
                id: self.id,
                generation,
                keys: keys.as_ref().map(Arc::downgrade),
            });
            keys
        })
    }
}

/// The issuer's configuration, published documents and shared diagnostics.
pub(crate) struct Provider {
    cfg: Config,
    /// The endpoint stated to core at open. Refreshes may replace all other metadata.
    authorization: OnceLock<String>,
    published: RwLock<Published>,
    epoch: KeyEpoch,
    reports: Reports,
    skip_log: SkipLog,
}

impl Provider {
    pub(crate) fn new(cfg: Config) -> Self {
        Provider {
            cfg,
            authorization: OnceLock::new(),
            published: RwLock::default(),
            epoch: KeyEpoch::new(),
            reports: Reports::default(),
            skip_log: SkipLog::default(),
        }
    }

    /// The settings this instance was opened with.
    pub(crate) fn config(&self) -> &Config {
        &self.cfg
    }

    /// The key set held, `None` until one has been fetched.
    pub(crate) fn keys(&self) -> Option<Arc<JwkSet>> {
        self.epoch.read(|| {
            self.published
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .keys
                .clone()
        })
    }

    /// Install a fixture key set.
    #[cfg(test)]
    pub(crate) fn hold_keys(&self, set: JwkSet) {
        self.publish_keys(set, None);
    }

    /// Publish the set and any discovery document staged with it.
    fn publish_keys(&self, set: JwkSet, discovery: Option<Arc<Discovered>>) {
        let keys = Arc::new(set);
        let mut published = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let old_discovery = discovery.and_then(|found| published.found.replace(found));
        let old_keys = published.keys.replace(keys);
        self.epoch.advance();
        drop(published);
        // The previous set can own many key allocations. Destroy it after releasing the write lock.
        drop((old_keys, old_discovery));
    }

    /// The discovered endpoints held, `None` until the document has been fetched.
    pub(crate) fn discovered(&self) -> Option<Arc<Discovered>> {
        self.published
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .found
            .clone()
    }

    /// Install the discovery document at open, before the instance serves requests.
    ///
    /// # Errors
    /// The request's `Fail`, or FAILED `F_PROTOCOL` for a document that is not usable. What was held stays.
    pub(crate) async fn warm_discovery<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let found = self.fetch_discovery(io).await?;
        if let Some(url) = &found.authorization_endpoint {
            self.authorization.get_or_init(|| url.clone());
        }
        self.published
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .found = Some(found);
        Ok(())
    }

    /// Fetch and validate discovery without publishing it.
    async fn fetch_discovery<I: Io>(&self, io: &I) -> Result<Arc<Discovered>, Fail> {
        let url = self.cfg.discovery_url();
        let answer = self.get(io, &url, Endpoint::Discovery).await?;
        let (found, notes) = parse_discovery(&answer.body, &self.cfg).map_err(|why| {
            with_retry_after(
                Fail::failed_because(failed::F_PROTOCOL, why),
                &answer,
                io.now_s(),
            )
        })?;
        for note in notes {
            io.log(
                level::WARN,
                0,
                &format!("the discovery document's login endpoint is ignored: {note}"),
            );
        }
        required_key_source(self.key_source(Some(&found)))
            .map_err(|fail| with_retry_after(fail, &answer, io.now_s()))?;
        Ok(Arc::new(found))
    }

    /// Fill an empty discovery slot on demand. A concurrent publication wins even if this fetch failed.
    async fn endpoints<I: Io>(&self, io: &I) -> Result<Arc<Discovered>, Fail> {
        if let Some(found) = self.discovered() {
            return Ok(found);
        }
        // Each suspended plugin call must own a pending host Need. Concurrent cold
        // lookups issue their own GET and use whichever metadata was published first.
        let fetched = self.fetch_discovery(io).await;
        let mut published = self
            .published
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = &published.found {
            return Ok(Arc::clone(found));
        }
        let found = fetched?;
        published.found = Some(Arc::clone(&found));
        Ok(found)
    }

    /// The key-set URL: the configured `jwks_url`, else the discovery document's `jwks_uri`.
    fn key_source<'a>(&'a self, found: Option<&'a Discovered>) -> Option<&'a str> {
        self.cfg
            .jwks_url
            .as_deref()
            .or_else(|| found.and_then(|found| found.jwks_uri.as_deref()))
    }

    /// Only open can supply a discovered redirect. A change (including from absent) needs a reload.
    pub(crate) fn discovered_authorization(&self) -> Option<&str> {
        self.authorization.get().map(String::as_str)
    }

    /// The IdP token endpoint: configured, else discovered; `None` when neither names one.
    ///
    /// # Errors
    /// The discovery `Fail`.
    pub(crate) async fn token_endpoint<I: Io>(&self, io: &I) -> Result<Option<String>, Fail> {
        if let Some(url) = &self.cfg.token_endpoint {
            return Ok(Some(url.clone()));
        }
        Ok(self.endpoints(io).await?.token_endpoint.clone())
    }

    /// Install the key set at open. Discovery is already loaded if it was required.
    ///
    /// # Errors
    /// The request's `Fail`, or FAILED `F_PROTOCOL` for a document that is not a key set.
    pub(crate) async fn warm_keys<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let found = self.discovered();
        let url = required_key_source(self.key_source(found.as_deref()))?;
        self.publish_keys(self.fetch_keys(io, url).await?, None);
        Ok(())
    }

    /// Re-fetch discovery and keys for the host. A changed source takes effect with its validated key set.
    ///
    /// # Errors
    /// The failed discovery request when no prior document or configured JWKS URL can supply a source,
    /// or the failure to identify, fetch or parse the key set.
    pub(crate) async fn refresh<I: Io>(&self, io: &I) -> Result<(), Fail> {
        let mut staged = None;
        if self.cfg.needs_discovery() {
            match self.fetch_discovery(io).await {
                Ok(found) => {
                    let mut published = self
                        .published
                        .write()
                        .unwrap_or_else(PoisonError::into_inner);
                    // Metadata can take effect independently when it still points at the same key source.
                    if self.key_source(published.found.as_deref()) == self.key_source(Some(&found))
                    {
                        published.found = Some(found);
                    } else {
                        staged = Some(found);
                    }
                }
                Err(e) => {
                    if self.discovered().is_none() && self.cfg.jwks_url.is_none() {
                        return Err(e);
                    }
                    io.log(
                        level::WARN,
                        0,
                        &format!(
                            "the discovery document could not be refreshed: {}",
                            e.text()
                        ),
                    );
                }
            }
        }
        let found = staged.clone().or_else(|| self.discovered());
        let url = required_key_source(self.key_source(found.as_deref()))?;
        let keys = self.fetch_keys(io, url).await?;
        self.publish_keys(keys, staged);
        Ok(())
    }

    /// Select the keys for a browser login's retry. Any keys published since its first check win,
    /// including an explicitly empty JWKS. Fetched keys belong to this login alone.
    ///
    /// # Errors
    /// Source or key-fetch failures when no concurrent publication can serve the retry.
    pub(crate) async fn login_keys<I: Io>(
        &self,
        io: &I,
        checked: Option<Arc<JwkSet>>,
    ) -> Result<Option<Arc<JwkSet>>, Fail> {
        // Only the allocation identity matters after the first verification. A weak pointer
        // prevents address reuse while allowing a retired set's key material to be dropped.
        let checked = checked.map(|keys| Arc::downgrade(&keys));
        let discovery = if self.cfg.jwks_url.is_none() {
            self.endpoints(io).await.map(|_| ())
        } else {
            Ok(())
        };
        let (keys, found) = {
            let published = self
                .published
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            (published.keys.clone(), published.found.clone())
        };
        if !same_key_snapshot(checked.as_ref(), keys.as_ref()) {
            return Ok(keys);
        }
        drop(keys);
        discovery?;
        let url = required_key_source(self.key_source(found.as_deref()))?;
        let fetched = self.fetch_keys(io, url).await;
        let published = self
            .published
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        if !same_key_snapshot(checked.as_ref(), published.keys.as_ref())
            || self.key_source(published.found.as_deref()) != Some(url)
        {
            return Ok(published.keys.clone());
        }
        drop(published);
        fetched.map(|set| Some(Arc::new(set)))
    }

    /// Fetch and parse a key set without publishing it.
    async fn fetch_keys<I: Io>(&self, io: &I, url: &str) -> Result<JwkSet, Fail> {
        let answer = self.get(io, url, Endpoint::KeySet).await?;
        let parsed = JwkSet::parse(&answer.body).map_err(|why| {
            with_retry_after(
                Fail::failed_because(failed::F_PROTOCOL, why),
                &answer,
                io.now_s(),
            )
        })?;
        if parsed.unsupported > 0 {
            if let Some(suppressed) = self.skip_log.admit(io.now_s()) {
                io.log(level::WARN, 0, &skip_line(&parsed, suppressed));
            }
        }
        if parsed.malformed > 0 {
            io.log(
                level::WARN,
                0,
                &format!(
                    "the key set carries {} malformed entries that cannot verify signatures",
                    parsed.malformed
                ),
            );
        }
        Ok(parsed.set)
    }

    /// One GET of a document the issuer serves: discovery or the key set. At an origin the operator wrote it states
    /// OPERATOR_INFRASTRUCTURE (`Config::egress_for`, declared at `check`); elsewhere the issuer class
    /// (`Config::issuer_egress`: OPEN_WEB with the public roots only, or DEFAULT carrying the operator CA, its only
    /// root, when the settings name one). Any non-2xx response means the provider failed to serve the document.
    async fn get<I: Io>(
        &self,
        io: &I,
        url: &str,
        endpoint: Endpoint,
    ) -> Result<crate::io::Answer, Fail> {
        let call = Call {
            method: "GET",
            url,
            headers: if endpoint == Endpoint::KeySet {
                JWKS_HEADERS
            } else {
                JSON_HEADERS
            },
            body: &[],
            max_body: MAX_BODY,
            trust: self.cfg.trust(),
            cert: None,
            egress: self.cfg.egress_for(url, self.cfg.issuer_egress()),
        };
        let answer = io
            .call(&call)
            .await
            .map_err(|e| self.reports.unreached(io, e, endpoint, url))?;
        if !(200..300).contains(&answer.status) {
            return Err(outage(endpoint, &answer, None, io.now_s()));
        }
        Ok(answer)
    }

    /// The destination-refusal reports, shared with the login's token call.
    pub(crate) fn reports(&self) -> &Reports {
        &self.reports
    }
}

fn required_key_source(source: Option<&str>) -> Result<&str, Fail> {
    source.ok_or_else(|| {
        Fail::failed_because(
            failed::F_PROTOCOL,
            "the discovery document has no 'jwks_uri'; set jwks_url explicitly",
        )
    })
}

fn same_key_snapshot(first: Option<&Weak<JwkSet>>, second: Option<&Arc<JwkSet>>) -> bool {
    first.map(Weak::as_ptr) == second.map(Arc::as_ptr)
}
