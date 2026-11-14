// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The inbound verdict cache, the plugin's own (the kernel keeps no verdict cache). It holds every
//! OIDC identity verified, so a repeat bearer is answered without a second decode, parse and
//! signature check. The key is the SHA-256 of the credential bytes (the credential itself is never
//! stored). An identity is held for its own `ttl_secs`, absent = 300 s and never past 3600 s. A
//! REJECT or a PASS is never cached. At most 4096 entries are held: at capacity the expired ones
//! go, then the oldest-inserted. A flush drops everything, and a verdict reached before a flush
//! never outlives it.

use foldhash::HashMap;
use std::collections::BTreeMap;
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use busbar_contract::auth::Principal;

/// TTL of a cached identity whose module suggested none, seconds.
const DEFAULT_TTL_SECS: u64 = 300;
/// The ceiling on any identity's cache TTL, seconds.
const MAX_TTL_SECS: u64 = 3600;
/// The most entries held.
pub const MAX_ENTRIES: usize = 4096;
/// The largest serialized identity held. A bigger one is judged afresh. The 4096 × 8 KiB bound
/// covers serialized content; Rust containers, cache entries and allocator overhead are additional.
pub const MAX_PRINCIPAL_BYTES: usize = 8 * 1024;

/// Count the serialized identity without allocating a second copy of its strings. Stop at the
/// existing cache bound, including JSON punctuation and escaped characters rather than only text.
fn serialized_len(p: &Principal) -> usize {
    #[derive(serde::Serialize)]
    struct View<'a> {
        id: &'a str,
        name: Option<&'a str>,
        roles: &'a [String],
        ttl_secs: Option<u64>,
    }
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(bytes.len());
            if self.0 > MAX_PRINCIPAL_BYTES {
                return Err(std::io::Error::other("identity exceeds cache bound"));
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    let view = View {
        id: &p.id,
        name: p.name.as_deref(),
        roles: &p.roles,
        ttl_secs: p.ttl_secs,
    };
    match serde_json::to_writer(&mut count, &view) {
        Ok(()) => count.0,
        Err(_) => MAX_PRINCIPAL_BYTES + 1,
    }
}

/// A cache hit: the identity held, and the TTL it has LEFT at the hit (`None` when its module
/// suggested none, as when it was first answered).
#[derive(Debug, Clone)]
pub struct Hit {
    /// The identity held.
    pub principal: Arc<Principal>,
    /// Its remaining TTL, seconds.
    pub ttl_secs: Option<u64>,
}

/// A flush generation: the cache's flush counter at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Generation(u64);

struct Entry {
    /// UNIX seconds; served while `expires_at > now`.
    expires_at: i64,
    /// The TTL it was stored with, seconds: no hit has more than this left (a clock stepped back
    /// would otherwise serve it past the ceiling).
    ttl: i64,
    inserted: u64,
    principal: Arc<Principal>,
}

#[derive(Default)]
struct State {
    entries: HashMap<[u8; 32], Entry>,
    /// `(expires_at, inserted)` to key: the expired entries, soonest first, without a sweep.
    expiry: BTreeMap<(i64, u64), [u8; 32]>,
    /// `inserted` to key: the oldest-inserted entry first.
    order: BTreeMap<u64, [u8; 32]>,
    /// Monotonic insert counter: the eviction order.
    seq: u64,
    /// Bumped by every flush, in the critical section that clears the map.
    flushes: u64,
}

/// The cache of identities this module verified. A hit takes the read lock and an `Arc` clone, so
/// concurrent hits never serialise.
#[derive(Default)]
pub struct VerdictCache {
    state: RwLock<State>,
}

fn key(credential: &str) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, credential.as_bytes());
    let mut k = [0_u8; 32];
    k.copy_from_slice(digest.as_ref());
    k
}

impl State {
    /// Drop `k` and its rows in both indexes.
    fn forget(&mut self, k: &[u8; 32]) {
        if let Some(e) = self.entries.remove(k) {
            self.expiry.remove(&(e.expires_at, e.inserted));
            self.order.remove(&e.inserted);
        }
    }

    /// Drop every entry no longer served at `now` (`expires_at <= now`), soonest first: only the
    /// expired ones are visited.
    fn purge_expired(&mut self, now: i64) {
        while let Some(first) = self.expiry.first_entry() {
            if first.key().0 > now {
                break;
            }
            let (_, k) = first.remove_entry();
            if let Some(e) = self.entries.remove(&k) {
                self.order.remove(&e.inserted);
            }
        }
    }

    /// Drop the oldest-inserted entry.
    fn evict_oldest(&mut self) {
        if let Some(first) = self.order.first_entry() {
            let k = first.remove();
            if let Some(e) = self.entries.remove(&k) {
                self.expiry.remove(&(e.expires_at, e.inserted));
            }
        }
    }
}

impl Entry {
    /// Whether it may be served at `now`: unexpired, and not further from expiry than its TTL.
    fn servable(&self, now: i64) -> bool {
        self.expires_at > now && self.expires_at.saturating_sub(now) <= self.ttl
    }
}

impl VerdictCache {
    fn read(&self) -> RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock(&self) -> RwLockWriteGuard<'_, State> {
        self.state.write().unwrap_or_else(PoisonError::into_inner)
    }

    /// The current flush generation: capture it BEFORE judging a credential.
    pub fn generation(&self) -> Generation {
        Generation(self.read().flushes)
    }

    /// The identity cached for `credential` at UNIX second `now`, with the TTL it has left; an
    /// expired entry is a miss and goes.
    pub fn get(&self, credential: &str, now: i64) -> Option<Hit> {
        if now == i64::MAX {
            // The fail-closed clock: nothing is served, nothing is evicted.
            return None;
        }
        let k = key(credential);
        match self.read().entries.get(&k) {
            Some(e) if e.servable(now) => {
                let left = u64::try_from(e.expires_at.saturating_sub(now)).unwrap_or(0);
                return Some(Hit {
                    principal: Arc::clone(&e.principal),
                    ttl_secs: e.principal.ttl_secs.map(|_| left),
                });
            }
            Some(_) => {}
            None => return None,
        }
        let mut state = self.lock();
        if state.entries.get(&k).is_some_and(|e| !e.servable(now)) {
            state.forget(&k);
        }
        None
    }

    /// Hold `principal`, the identity `credential` verified as at UNIX second `now`, unless a flush
    /// landed since `generation` was captured.
    pub fn put(&self, credential: &str, principal: &Principal, now: i64, generation: Generation) {
        let ttl = principal
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .min(MAX_TTL_SECS);

        if ttl == 0 || serialized_len(principal) > MAX_PRINCIPAL_BYTES {
            return;
        }
        let k = key(credential);
        let mut state = self.lock();
        if state.flushes != generation.0 {
            return;
        }
        if state.entries.len() >= MAX_ENTRIES && !state.entries.contains_key(&k) {
            state.purge_expired(now);
            if state.entries.len() >= MAX_ENTRIES {
                state.evict_oldest();
            }
        }
        state.seq += 1;
        let inserted = state.seq;
        let ttl = i64::try_from(ttl).unwrap_or(i64::MAX);
        let expires_at = now.saturating_add(ttl);
        state.forget(&k);
        state.expiry.insert((expires_at, inserted), k);
        state.order.insert(inserted, k);
        state.entries.insert(
            k,
            Entry {
                expires_at,
                ttl,
                inserted,
                principal: Arc::new(principal.clone()),
            },
        );
    }

    /// Drop every entry (the admin flush, every `refresh`): how many there were.
    pub fn flush(&self) -> usize {
        let mut state = self.lock();
        state.flushes += 1;
        let n = state.entries.len();
        state.entries.clear();
        state.expiry.clear();
        state.order.clear();
        n
    }
}

#[cfg(test)]
#[path = "tests/verdicts_tests.rs"]
mod tests;
