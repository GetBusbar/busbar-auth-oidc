// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The inbound verdict cache, the plugin's own (the kernel keeps no verdict cache). It holds every
//! OIDC identity verified, so a repeat bearer is answered without a second decode, parse and
//! signature check. The key is the SHA-256 of the credential bytes (the credential itself is never
//! stored). An identity is held for its own `ttl_secs`, absent = 300 s and never past 3600 s. A
//! REJECT or a PASS is never cached. At most 4096 entries are held (`quick_cache`, O(1) eviction);
//! an expired one is never served and goes when it is next read. A flush drops everything, and a verdict reached before a flush
//! never outlives it.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, VecDeque};

use foldhash::{HashMap, HashMapExt};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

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
#[cfg(test)]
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

#[derive(Clone)]
struct Entry {
    /// UNIX seconds; served while `expires_at > now`.
    expires_at: i64,
    /// The TTL it was stored with, seconds: no hit has more than this left (a clock stepped back
    /// would otherwise serve it past the ceiling).
    ttl: i64,
    inserted: u64,
    /// Past this instant (the process clock) the entry is surely no longer servable: its TTL and
    /// [`SWEEP_GRACE`] have run out since it was held. A [`VerdictCache::sweep`] then drops it.
    held_until: Instant,
    principal: Arc<Principal>,
}

/// How long past its TTL (by the process clock) an entry is kept before a sweep drops it: a
/// request stamped before the entry expired may still be in flight, and the host's clock and the
/// process clock may drift apart by a little.
const SWEEP_GRACE: Duration = Duration::from_secs(120);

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
    /// Every insert as `(inserted, key)`, oldest first: the eviction order, read without a scan.
    /// A record whose key no longer holds the entry of that insert is stale and skipped.
    order: VecDeque<(u64, [u8; 32])>,
    /// Every insert as `(expires_at, inserted, key)`, soonest expiry on top: the expired entries
    /// a full cache drops, found without a scan. Stale records are skipped as in `order`.
    expiry: BinaryHeap<Reverse<(i64, u64, [u8; 32])>>,
}

impl State {
    /// Whether the record of insert `seq` under `key` is the entry the map holds.
    fn live(&self, seq: u64, key: &[u8; 32]) -> bool {
        self.entries.get(key).is_some_and(|e| e.inserted == seq)
    }

    /// Drop every entry expired at `now` (`expires_at <= now`), soonest first.
    fn drop_expired(&mut self, now: i64) {
        while let Some(Reverse((expires_at, seq, key))) = self.expiry.peek().copied() {
            if expires_at > now {
                break;
            }
            self.expiry.pop();
            if self.live(seq, &key) {
                self.entries.remove(&key);
            }
        }
    }

    /// Drop the oldest-inserted entry held.
    fn drop_oldest(&mut self) {
        while let Some((seq, key)) = self.order.pop_front() {
            if self.live(seq, &key) {
                self.entries.remove(&key);
                return;
            }
        }
    }

    /// Rebuild both orders from the entries once stale records in either outnumber the live ones, so
    /// neither grows past twice the entries (plus a constant) however often keys are replaced.
    fn compact(&mut self) {
        let bound = 2 * self.entries.len() + COMPACT_SLACK;
        if self.order.len() <= bound && self.expiry.len() <= bound {
            return;
        }
        self.rebuild();
    }

    /// Both orders, rebuilt from the entries alone.
    fn rebuild(&mut self) {
        let mut order: Vec<(u64, [u8; 32])> =
            self.entries.iter().map(|(k, e)| (e.inserted, *k)).collect();
        order.sort();
        self.expiry = self
            .entries
            .iter()
            .map(|(k, e)| Reverse((e.expires_at, e.inserted, *k)))
            .collect();
        self.order = order.into();
    }

    /// Hold `entry` under `key`, recorded in both orders.
    fn insert(&mut self, key: [u8; 32], entry: Entry) {
        self.order.push_back((entry.inserted, key));
        self.expiry
            .push(Reverse((entry.expires_at, entry.inserted, key)));
        self.entries.insert(key, entry);
        self.compact();
    }

    /// Drop everything held, and the memory that held it: a flushed cache is back at idle.
    fn clear(&mut self) {
        self.entries = HashMap::new();
        self.order = VecDeque::new();
        self.expiry = BinaryHeap::new();
    }
}

/// Stale order records tolerated past twice the entries before both orders are rebuilt.
const COMPACT_SLACK: usize = 64;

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
    /// The current flush generation: capture it BEFORE judging a credential.
    pub fn generation(&self) -> Generation {
        Generation(*self.flushes.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// The identity cached for `credential` at UNIX second `now`, with the TTL it has left; an
    /// expired entry is a miss and goes.
    #[cfg(test)]
    pub fn get(&self, credential: &str, now: i64) -> Option<Hit> {
        self.with_hit(credential, now, |principal, ttl_secs| Hit {
            principal: Arc::clone(principal),
            ttl_secs,
        })
    }

    /// [`Self::get`], answered by `f` over the identity held and the TTL it has left, under the
    /// read lock: a hit takes no reference count on the identity (a shared line every core
    /// serving the same bearer would write). `f` must not reach this cache.
    pub fn with_hit<R>(
        &self,
        credential: &str,
        now: i64,
        f: impl FnOnce(&Arc<Principal>, Option<u64>) -> R,
    ) -> Option<R> {
        if now == i64::MAX {
            // The fail-closed clock: nothing is served, nothing is evicted.
            return None;
        }
        let k = key(credential);
        {
            let state = self.read();
            match state.entries.get(&k) {
                Some(e) if e.servable(now) => {
                    let left = u64::try_from(e.expires_at.saturating_sub(now)).unwrap_or(0);
                    return Some(f(&e.principal, e.principal.ttl_secs.map(|_| left)));
                }
                Some(_) => {}
                None => return None,
            }
        }
        let mut state = self.lock();
        if state.entries.get(&k).is_some_and(|e| !e.servable(now)) {
            state.forget(&k);
        }
        self.entries.remove_if(&k, |e| !e.servable(now));
        None
    }

    /// Hold `principal`, the identity `credential` verified as at UNIX second `now`, unless a flush
    /// landed since `generation` was captured.
    #[cfg(test)]
    pub fn put(&self, credential: &str, principal: &Principal, now: i64, generation: Generation) {
        self.hold(
            credential,
            &Arc::new(principal.clone()),
            now,
            Instant::now(),
            generation,
        );
    }

    /// [`Self::put`] of an identity already shared: the cache holds another reference to it, no
    /// copy. `now_mono` is the op's one monotonic reading, the clock [`Self::sweep`] is run on.
    pub fn hold(
        &self,
        credential: &str,
        principal: &Arc<Principal>,
        now: i64,
        now_mono: Instant,
        generation: Generation,
    ) {
        let ttl = principal
            .ttl_secs
            .unwrap_or(DEFAULT_TTL_SECS)
            .min(MAX_TTL_SECS);

        if ttl == 0 || serialized_len(principal) > MAX_PRINCIPAL_BYTES {
            return;
        }
        let k = key(credential);
        let ttl = i64::try_from(ttl).unwrap_or(i64::MAX);
        let flushes = self.flushes.read().unwrap_or_else(PoisonError::into_inner);
        if *flushes != generation.0 {
            return;
        }
        if state.entries.len() >= MAX_ENTRIES && !state.entries.contains_key(&k) {
            // The expired ones go, then the oldest-inserted: each found through its order, not
            // by a scan of every entry under the write lock.
            state.drop_expired(now);
            if state.entries.len() >= MAX_ENTRIES {
                state.drop_oldest();
            }
        }
        state.seq += 1;
        let held_until = now_mono
            .checked_add(Duration::from_secs(ttl).saturating_add(SWEEP_GRACE))
            .unwrap_or_else(|| now_mono + SWEEP_GRACE);
        let ttl = i64::try_from(ttl).unwrap_or(i64::MAX);
        let inserted = state.seq;
        state.insert(
            k,
            Entry {
                expires_at,
                ttl,
                inserted,
                held_until,
                principal: Arc::clone(principal),
            },
        );
    }

    /// THE RETURN TO IDLE (every `tick`): drop the entries whose TTL ran out a while ago
    /// ([`Entry::held_until`]), which no request could be served from, and give back the memory a
    /// burst of identities grew the cache to. Without it an expired entry is held until its
    /// credential is presented again or the cache fills. How many went.
    pub fn sweep(&self, now: Instant) -> usize {
        // Look first under the read lock: a sweep that finds nothing blocks no verify.
        if !self.read().entries.values().any(|e| e.held_until <= now) {
            return 0;
        }
        let mut state = self.lock();
        let before = state.entries.len();
        state.entries.retain(|_, e| e.held_until > now);
        let swept = before - state.entries.len();
        if swept == 0 {
            return 0;
        }
        if state.entries.is_empty() {
            let (seq, flushes) = (state.seq, state.flushes);
            *state = State {
                seq,
                flushes,
                ..State::default()
            };
        } else {
            state.entries.shrink_to_fit();
            state.rebuild();
        }
        swept
    }

    /// Drop every entry (the admin flush, every `refresh`): how many there were.
    pub fn flush(&self) -> usize {
        let mut state = self.lock();
        state.flushes += 1;
        let n = state.entries.len();
        state.clear();
        n
    }

    /// How many entries are held.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
#[path = "tests/verdicts_tests.rs"]
mod tests;
