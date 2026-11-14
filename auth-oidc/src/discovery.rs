// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE ISSUER'S DISCOVERY DOCUMENT (`<issuer>/.well-known/openid-configuration`), fetched on the
//! first op that needs it and again a day later ([`REDISCOVER`]) or after a `refresh`, sans-IO
//! single-flight like the JWKS ([`crate::cache`]). It names the JWKS url when `jwks_url` is not
//! configured, and whichever login endpoint is not. A failed fetch is remembered with its error for
//! `jwks_min_refetch_secs`, so an unreachable issuer is not asked again per request. The document's
//! own `issuer` must equal the issuer it was requested from (RFC 8414 §3.3), so a poisoned response
//! cannot repoint `jwks_uri`.

use std::sync::{Arc, Mutex, OnceLock};
use std::task::Poll;
use std::time::{Duration, Instant};

use busbar_contract::abi::mechanism::ticket::Ticket;
use serde::Deserialize;

use crate::fetch::{Doc, Fetch};
use crate::flight::{Flight, Step};
use crate::OidcConfig;

/// Where the discovery document of `cfg`'s issuer is served.
pub fn discovery_url(cfg: &OidcConfig) -> String {
    #[expect(
        clippy::disallowed_methods,
        reason = "config: the url is built once per instance from the configured issuer, on its first fetch, and kept"
    )]
    let url = format!(
        "{}/.well-known/openid-configuration",
        cfg.issuer.trim_end_matches('/')
    );
    url
}

/// One member of the discovery document, as far as this module reads it.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum Member {
    /// Not named by the document.
    #[default]
    Absent,
    /// A string.
    Text(String),
    /// Named, but not a string (a number, `null`, an object, ...).
    Other,
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Member;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Member, E> {
                Ok(Member::Text(v.into()))
            }
            fn visit_string<E>(self, v: String) -> Result<Member, E> {
                Ok(Member::Text(v))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_unit<E>(self) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_none<E>(self) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Member, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Member::Other)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Member, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(Member::Other)
            }
        }
        d.deserialize_any(Read)
    }
}

/// The discovery document: the members this module reads, each as it arrived.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
pub struct DiscoveryDoc {
    #[serde(default)]
    issuer: Member,
    #[serde(default)]
    jwks_uri: Member,
    #[serde(default)]
    authorization_endpoint: Member,
    #[serde(default)]
    token_endpoint: Member,
}

impl DiscoveryDoc {
    /// The member named `field` (one of the three endpoint members); `None` for any other name.
    pub fn member(&self, field: &str) -> Option<&Member> {
        match field {
            "jwks_uri" => Some(&self.jwks_uri),
            "authorization_endpoint" => Some(&self.authorization_endpoint),
            "token_endpoint" => Some(&self.token_endpoint),
            _ => None,
        }
    }

    /// The string member `field` names, `None` when it is absent or not a string.
    #[cfg(test)]
    pub fn text(&self, field: &str) -> Option<&str> {
        match self.member(field) {
            Some(Member::Text(url)) => Some(url),
            _ => None,
        }
    }
}

/// One member of the discovery document, as far as this module reads it.
#[derive(Debug, Default, PartialEq, Eq)]
pub enum Member {
    /// Not named by the document.
    #[default]
    Absent,
    /// A string.
    Text(String),
    /// Named, but not a string (a number, `null`, an object, ...).
    Other,
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Read;
        impl<'de> serde::de::Visitor<'de> for Read {
            type Value = Member;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any JSON value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Member, E> {
                Ok(Member::Text(v.to_owned()))
            }
            fn visit_string<E>(self, v: String) -> Result<Member, E> {
                Ok(Member::Text(v))
            }
            fn visit_bool<E>(self, _: bool) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_i64<E>(self, _: i64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_u64<E>(self, _: u64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_f64<E>(self, _: f64) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_unit<E>(self) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_none<E>(self) -> Result<Member, E> {
                Ok(Member::Other)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Member, A::Error> {
                while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
                Ok(Member::Other)
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Member, A::Error> {
                while map
                    .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                    .is_some()
                {}
                Ok(Member::Other)
            }
        }
        d.deserialize_any(Read)
    }
}

/// The discovery document: the members this module reads, each as it arrived.
#[derive(Debug, Default, PartialEq, Eq, Deserialize)]
pub struct DiscoveryDoc {
    #[serde(default)]
    issuer: Member,
    #[serde(default)]
    jwks_uri: Member,
    #[serde(default)]
    authorization_endpoint: Member,
    #[serde(default)]
    token_endpoint: Member,
}

impl DiscoveryDoc {
    /// The member named `field` (one of the three endpoint members); `None` for any other name.
    pub fn member(&self, field: &str) -> Option<&Member> {
        match field {
            "jwks_uri" => Some(&self.jwks_uri),
            "authorization_endpoint" => Some(&self.authorization_endpoint),
            "token_endpoint" => Some(&self.token_endpoint),
            _ => None,
        }
    }

    /// The string member `field` names, `None` when it is absent or not a string.
    #[cfg(test)]
    pub fn text(&self, field: &str) -> Option<&str> {
        match self.member(field) {
            Some(Member::Text(url)) => Some(url),
            _ => None,
        }
    }
}

/// The discovery document `fetched` from `url`, validated against `cfg`'s issuer.
pub fn check_document(
    cfg: &OidcConfig,
    url: &str,
    fetched: Result<String, String>,
) -> Result<DiscoveryDoc, String> {
    let url = &crate::fetch::shown(url);
    #[expect(
        clippy::disallowed_methods,
        reason = "error: the refusal text is built only for a failed fetch"
    )]
    let body = fetched.map_err(|e| {
        format!(
            "OIDC discovery fetch failed ({url}): {e}; configure the required endpoints explicitly"
        )
    })?;
    // A body that is JSON but not an object names no member, so it is refused below as one
    // that names no issuer.
    let parsed = if crate::is_json_object(body.as_bytes()) {
        serde_json::from_str::<DiscoveryDoc>(&body)
    } else {
        serde_json::from_str::<serde::de::IgnoredAny>(&body).map(|_| DiscoveryDoc::default())
    };
    let doc = parsed.map_err(busbar_contract::abi::sdk::auth_kit::json_error(
        "OIDC discovery document is not JSON",
    ))?;
    match &doc.issuer {
        Member::Text(doc_issuer) if *doc_issuer == cfg.issuer => {
            if cfg.jwks_url.is_none() && !matches!(doc.jwks_uri, Member::Text(_)) {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "error: the refusal text is built only for a refused document"
                )]
                let refused = format!(
                    "OIDC discovery document names no jwks_uri ({url}); configure jwks_url explicitly"
                );
                return Err(refused);
            }
            Ok(doc)
        }
        Member::Text(other) => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal text is built only for a refused document"
            )]
            let refused = format!(
                "OIDC discovery document's issuer '{}' does not match the configured issuer '{}' \
                 ({url}); refusing to trust its endpoints",
                crate::untrusted(other),
                cfg.issuer
            );
            Err(refused)
        }
        Member::Absent | Member::Other => {
            #[expect(
                clippy::disallowed_methods,
                reason = "error: the refusal text is built only for a refused document"
            )]
            let refused = format!(
                "OIDC discovery document has no 'issuer' ({url}); refusing to trust its endpoints"
            );
            Err(refused)
        }
    }
}

/// How long a fetched document is held before the issuer is asked again: an IdP that moves its
/// keys or endpoints is followed within a day.
pub const REDISCOVER: Duration = Duration::from_secs(24 * 3600);

/// Where the document stands.
enum State {
    /// Never fetched.
    Idle,
    /// A caller's fetch is in flight, and the document it re-discovers (served meanwhile), if any.
    Flight(Flight, Option<Arc<DiscoveryDoc>>),
    /// Fetched and valid; asked for again after `due`'s elapsed duration (`None`: at its next use,
    /// after a `refresh`). Keeping the start and duration avoids overflowing `Instant` for an
    /// accepted retry interval as large as `u64::MAX` seconds.
    Done {
        doc: Arc<DiscoveryDoc>,
        due: Option<(Instant, Duration)>,
    },
    /// The last fetch failed at `at`, with `error`, and there was no document to keep.
    Failed { error: String, at: Instant },
}

/// The issuer's discovery document, single-flight.
pub struct Discovery {
    /// How long a failure is answered before the issuer is asked again.
    retry: Duration,
    /// Where the issuer's document is served, built on the first fetch.
    url: OnceLock<String>,
    /// Where the document stands, and the ops waiting on its fetch (woken when it resolves).
    state: Mutex<(State, Vec<Ticket>)>,
}

impl Discovery {
    /// A document not yet fetched, a failure answered for `retry`.
    pub fn new(retry: Duration) -> Self {
        Self {
            retry,
            url: OnceLock::new(),
            state: Mutex::new((State::Idle, Vec::new())),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, (State, Vec<Ticket>)> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Have the document asked for again at its next use (a `refresh`), the one held serving
    /// meanwhile; a failure held for its retry interval is dropped, so the next use asks again.
    pub fn expire(&self) {
        let mut guard = self.lock();
        match &mut guard.0 {
            State::Done { due, .. } => *due = None,
            state @ State::Failed { .. } => *state = State::Idle,
            State::Idle | State::Flight(..) => {}
        }
    }

    /// The validated document of `cfg`'s issuer, fetched through `io` when nobody has yet, or
    /// again once it is due ([`REDISCOVER`], [`Self::expire`]); PENDING while this caller's fetch
    /// is in flight, WAIT while another's is and there is no document to serve meanwhile.
    pub fn document(
        &self,
        cfg: &OidcConfig,
        now: Instant,
        io: &mut dyn Fetch,
    ) -> Step<Result<Arc<DiscoveryDoc>, String>> {
        let url = self.url.get_or_init(|| discovery_url(cfg));
        let me = io.caller();
        {
            let mut guard = self.lock();
            let (state, waiters) = &mut *guard;
            match &*state {
                State::Done { doc, due }
                    if due.is_some_and(|(at, wait)| now.saturating_duration_since(at) < wait) =>
                {
                    return Step::Ready(Ok(Arc::clone(doc)));
                }
                State::Flight(fl, _) if fl.mine(me) => {}
                State::Flight(fl, Some(prev)) if fl.held_against(me, now) => {
                    return Step::Ready(Ok(Arc::clone(prev)));
                }
                State::Flight(fl, None) if fl.held_against(me, now) => {
                    let Some(me) = me else {
                        return Step::Ready(
                            check_document(cfg, &url, Err(io.cannot_pend(&url))).map(Arc::new),
                        );
                    };
                    if !waiters.contains(&me) {
                        waiters.push(me);
                    }
                    return Step::Wait;
                }
                State::Failed { error, at } if now.saturating_duration_since(*at) < self.retry => {
                    return Step::Ready(Err(error.clone()));
                }
                _ => {
                    let prev = match &*state {
                        State::Done { doc, .. } | State::Flight(_, Some(doc)) => {
                            Some(Arc::clone(doc))
                        }
                        _ => None,
                    };
                    // An op that resumed with its own exchange in flight (a token POST, a JWKS
                    // GET) to another url must carry it on: claiming a flight here would make
                    // it ask for the discovery document and drop that exchange (a single-use
                    // code redeemed twice). It is served the previous document instead.
                    if io.busy_elsewhere(&url) {
                        if let Some(prev) = prev.clone() {
                            return Step::Ready(Ok(prev));
                        }
                    }
                    let Some(owner) = me else {
                        if let Some(prev) = prev {
                            return Step::Ready(Ok(prev));
                        }
                        return Step::Ready(
                            check_document(cfg, &url, Err(io.cannot_pend(&url))).map(Arc::new),
                        );
                    };
                    *state = State::Flight(Flight { owner, at: now }, prev);
                }
            }
        }
        let fetched = match io.get(Doc::Discovery, &url) {
            Poll::Pending => return Step::Pending,
            Poll::Ready(r) => r,
        };
        let checked = check_document(cfg, &url, fetched).map(Arc::new);
        let mut guard = self.lock();
        let (state, waiters) = &mut *guard;

        let mut failed = None;
        let mut kept = None;
        let (answer, waiters) = match (checked, &*state) {
            (Ok(_), State::Done { doc, due })
                if due.is_some_and(|(at, wait)| now.saturating_duration_since(at) < wait) =>
            {
                (Ok(Arc::clone(doc)), Vec::new())
            }
            (Ok(doc), _) => {
                *state = State::Done {
                    doc: Arc::clone(&doc),
                    due: Some((now, REDISCOVER)),
                };
                (Ok(doc), std::mem::take(waiters))
            }
            (Err(error), State::Flight(fl, prev)) if fl.mine(me) => {
                let answer = match prev.clone() {
                    Some(prev) => {
                        kept = Some(error);
                        *state = State::Done {
                            doc: Arc::clone(&prev),
                            due: Some((now, self.retry)),
                        };
                        Ok(prev)
                    }
                    None => {
                        failed = Some(error.clone());
                        *state = State::Failed {
                            error: error.clone(),
                            at: now,
                        };
                        Err(error)
                    }
                };
                (answer, std::mem::take(waiters))
            }
            (Err(_), State::Done { doc, .. } | State::Flight(_, Some(doc))) => {
                (Ok(Arc::clone(doc)), Vec::new())
            }
            (Err(error), _) => (Err(error), Vec::new()),
        };
        drop(guard);
        if let Some(e) = failed {
            tracing::warn!(module = "oidc", url = %crate::fetch::shown(&url), error = %e, "OIDC discovery failed");
        }
        if let Some(e) = kept {
            tracing::warn!(module = "oidc", url = %crate::fetch::shown(&url), error = %e, "OIDC re-discovery failed; serving the previous document");
        }

        if !waiters.is_empty() {
            io.wake(&waiters);
        }
        Step::Ready(answer)
    }
}

#[cfg(test)]
#[path = "tests/discovery_tests.rs"]
mod tests;
