// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The verdict cache's rules, as 1.5.5's engine credential cache held them (v1.5.5

use super::*;

fn principal(ttl: Option<u64>) -> Principal {
    let mut p = Principal::from_id("oidc:u1");
    p.ttl_secs = ttl;
    p
}

#[test]
fn an_identity_is_held_for_its_ttl_and_never_past_the_ceiling() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("cred-a", &principal(None), t, c.generation());
    assert!(c.get("cred-a", t + 299).is_some(), "the 300 s default");
    assert!(c.get("cred-a", t + 300).is_none(), "expired is a miss");
    assert!(c.lock().entries.is_empty(), "and goes");

    c.put("cred-b", &principal(Some(10)), t, c.generation());
    assert!(c.get("cred-b", t + 9).is_some());
    assert!(c.get("cred-b", t + 10).is_none(), "the token's own TTL");

    c.put("cred-c", &principal(Some(999_999)), t, c.generation());
    assert!(c.get("cred-c", t + 3599).is_some());
    assert!(c.get("cred-c", t + 3600).is_none(), "the 3600 s ceiling");

    c.put("cred-d", &principal(Some(0)), t, c.generation());
    assert!(c.get("cred-d", t).is_none(), "a zero TTL holds nothing");
}

#[test]
fn a_flush_drops_everything_and_counts_it() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("cred-a", &principal(None), t, c.generation());
    c.put("cred-b", &principal(None), t, c.generation());
    assert_eq!(c.flush(), 2);
    assert!(c.get("cred-a", t + 1).is_none());
    assert_eq!(c.flush(), 0, "nothing left to drop");
}

/// 1.5.5's flush-generation rule: a verify in flight across a flush cannot put back the identity
#[test]
fn an_identity_judged_before_a_flush_is_not_put_back_after_it() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    let before = c.generation();
    assert_eq!(c.flush(), 0);
    c.put("cred-a", &principal(None), t, before);
    assert!(
        c.get("cred-a", t + 1).is_none(),
        "the pre-flush verdict is dropped"
    );
    c.put("cred-a", &principal(None), t, c.generation());
    assert!(
        c.get("cred-a", t + 1).is_some(),
        "a post-flush verdict lands"
    );
}

#[test]
fn the_bound_holds_by_evicting_the_oldest_inserted() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    for i in 0..MAX_ENTRIES {
        c.put(
            &format!("cred-{i}"),
            &principal(Some(300)),
            t,
            c.generation(),
        );
    }
    c.put("one-more", &principal(Some(300)), t, c.generation());
    assert_eq!(c.lock().entries.len(), MAX_ENTRIES);
    assert!(c.get("cred-0", t + 1).is_none(), "the oldest went");
    assert!(c.get("one-more", t + 1).is_some());
}

#[test]
fn a_zero_ttl_identity_is_not_inserted() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("cred-z", &principal(Some(0)), t, c.generation());
    assert_eq!(c.flush(), 0, "nothing was held");
}

#[test]
fn an_identity_over_8_kib_is_not_cached() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    let mut big = principal(Some(300));
    big.roles = (0..200).map(|i| format!("{i:0>48}")).collect();
    c.put("cred-big", &big, t, c.generation());
    assert!(c.get("cred-big", t + 1).is_none(), "over 8 KiB: not held");
    let mut fits = principal(Some(300));
    fits.roles = (0..100).map(|i| format!("{i:0>48}")).collect();
    c.put("cred-fits", &fits, t, c.generation());
    assert!(c.get("cred-fits", t + 1).is_some(), "under 8 KiB: held");
}

#[test]
fn many_tiny_roles_count_their_serialized_overhead_toward_the_existing_bound() {
    let c = VerdictCache::default();
    let mut p = principal(Some(300));
    p.roles = vec!["r".to_string(); 4096];
    assert!(p.id.len() + p.roles.iter().map(String::len).sum::<usize>() < MAX_PRINCIPAL_BYTES);
    c.put("tiny-role-token", &p, 1_700_000_000, c.generation());
    assert!(c.get("tiny-role-token", 1_700_000_001).is_none());
    p.roles.truncate(16);
    c.put("small-token", &p, 1_700_000_000, c.generation());
    assert!(c.get("small-token", 1_700_000_001).is_some());
}

#[test]
fn a_clock_stepped_back_past_the_stored_ttl_is_a_miss() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("cred-a", &principal(Some(300)), t, c.generation());
    assert!(c.get("cred-a", t - 3000).is_none(), "left would be 3300 s");
    assert!(c.lock().entries.is_empty(), "and goes");
}

#[test]
fn the_fail_closed_clock_misses_without_evicting() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("cred-a", &principal(None), t, c.generation());
    assert!(c.get("cred-a", i64::MAX).is_none());
    assert!(c.get("cred-a", t + 1).is_some(), "still held");
}

#[test]
fn a_full_cache_drops_expired_entries_before_evicting_a_live_one() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    c.put("live", &principal(Some(3000)), t, c.generation());
    for i in 1..MAX_ENTRIES {
        c.put(
            &format!("short-{i}"),
            &principal(Some(10)),
            t,
            c.generation(),
        );
    }
    assert_eq!(c.lock().entries.len(), MAX_ENTRIES);
    let later = t + 100;
    c.put("fresh", &principal(Some(300)), later, c.generation());
    assert_eq!(
        c.lock().entries.len(),
        2,
        "the expired entries were purged, not one live entry evicted"
    );
    assert!(
        c.get("live", later).is_some(),
        "the oldest live entry survives"
    );
    assert!(c.get("fresh", later).is_some());
}

/// The cache as it evicted before its orders: a scan for the expired, then for the oldest.
#[derive(Default)]
struct Scanned {
    entries: HashMap<[u8; 32], (i64, i64, u64)>,
    seq: u64,
}

impl Scanned {
    fn get(&mut self, credential: &str, now: i64) -> bool {
        if now == i64::MAX {
            return false;
        }
        let k = key(credential);
        let servable = |&(expires_at, ttl, _): &(i64, i64, u64)| {
            expires_at > now && expires_at.saturating_sub(now) <= ttl
        };
        match self.entries.get(&k) {
            Some(e) if servable(e) => true,
            Some(_) => {
                self.entries.remove(&k);
                false
            }
            None => false,
        }
    }

    fn put(&mut self, credential: &str, ttl: u64, now: i64) {
        let k = key(credential);
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&k) {
            self.entries.retain(|_, e| e.0 > now);
            if self.entries.len() >= MAX_ENTRIES {
                if let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, e)| e.2)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest);
                }
            }
        }
        self.seq += 1;
        let ttl = i64::try_from(ttl).unwrap();
        self.entries
            .insert(k, (now.saturating_add(ttl), ttl, self.seq));
    }
}

/// The orders evict exactly what the scans evicted, over a long mixed run at and around the
/// bound: replaced keys, clocks stepped back and forth, expiries landing together, flushes.
#[test]
fn eviction_by_order_matches_eviction_by_scan() {
    let c = VerdictCache::default();
    let mut oracle = Scanned::default();
    let mut rng = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    let base = 1_700_000_000_i64;
    for step in 0..60_000_u64 {
        let r = next();
        let cred = format!("cred-{}", r % 6_000);
        let now = base + i64::try_from(step / 8).unwrap() - i64::try_from(r >> 60).unwrap();
        match (r >> 20) % 16 {
            0..=8 => {
                let ttl = [5, 60, 300, 299, 3600][usize::try_from((r >> 32) % 5).unwrap()];
                c.put(&cred, &principal(Some(ttl)), now, c.generation());
                oracle.put(&cred, ttl, now);
            }
            9..=14 => {
                assert_eq!(
                    c.get(&cred, now).is_some(),
                    oracle.get(&cred, now),
                    "step {step}"
                );
            }
            _ if step % 7_000 == 3 => {
                assert_eq!(c.flush(), oracle.entries.len());
                oracle.entries.clear();
            }
            _ => {}
        }
        if step % 997 == 0 {
            let state = c.lock();
            let held: std::collections::HashSet<_> = state.entries.keys().copied().collect();
            let want: std::collections::HashSet<_> = oracle.entries.keys().copied().collect();
            assert_eq!(held, want, "step {step}");
            assert!(state.order.len() <= 2 * state.entries.len() + COMPACT_SLACK + 1);
            assert!(state.expiry.len() <= 2 * state.entries.len() + COMPACT_SLACK + 1);
        }
    }
    let state = c.lock();
    assert_eq!(state.entries.len(), oracle.entries.len());
    for (k, e) in &state.entries {
        let o = oracle.entries[k];
        assert_eq!((e.expires_at, e.ttl, e.inserted), o);
    }
}

/// A sweep drops only what ran past its TTL and the grace, keeps the rest servable, and leaves an
/// emptied cache holding no memory.
#[test]
fn a_sweep_returns_an_expired_burst_to_idle() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    let start = Instant::now();
    for i in 0..1_000 {
        c.put(
            &format!("short-{i}"),
            &principal(Some(10)),
            t,
            c.generation(),
        );
    }
    c.put("long", &principal(Some(3000)), t, c.generation());
    assert_eq!(c.sweep(start), 0, "nothing has run out yet");
    assert_eq!(
        c.sweep(start + Duration::from_secs(10) + SWEEP_GRACE - Duration::from_secs(1)),
        0,
        "within the grace"
    );
    let later = start + Duration::from_secs(11) + SWEEP_GRACE;
    assert_eq!(c.sweep(later), 1_000);
    assert!(
        c.get("long", t + 100).is_some(),
        "the live one is still served"
    );
    {
        let state = c.lock();
        assert_eq!(state.entries.len(), 1);
        assert_eq!((state.order.len(), state.expiry.len()), (1, 1));
        assert!(
            state.entries.capacity() < 100,
            "{}",
            state.entries.capacity()
        );
    }
    // An eviction after a sweep still finds the oldest through the rebuilt order.
    for i in 0..MAX_ENTRIES {
        c.put(
            &format!("fill-{i}"),
            &principal(Some(300)),
            t,
            c.generation(),
        );
    }
    assert!(c.get("long", t + 1).is_none(), "the oldest went first");
    assert_eq!(
        c.sweep(start + Duration::from_secs(3001) + SWEEP_GRACE),
        MAX_ENTRIES
    );
    let state = c.lock();
    assert!(state.entries.is_empty() && state.entries.capacity() == 0);
    assert_eq!((state.order.capacity(), state.expiry.capacity()), (0, 0));
    assert_eq!(
        state.seq,
        1_001 + MAX_ENTRIES as u64,
        "the insert order carries on"
    );
}

/// A full cache that keeps meeting new identities with unexpired TTLs evicts one per insert, so the
/// insertion order stays near the cap while the expiry heap would gain a record per insert: both
/// must stay bounded by the entries held.
#[test]
fn a_full_cache_fed_new_identities_keeps_both_orders_bounded() {
    let c = VerdictCache::default();
    let t = 1_700_000_000;
    for i in 0..(3 * MAX_ENTRIES + 500) {
        c.put(
            &format!("fresh-{i}"),
            &principal(Some(3600)),
            t,
            c.generation(),
        );
    }
    let state = c.lock();
    assert_eq!(state.entries.len(), MAX_ENTRIES);
    let bound = 2 * state.entries.len() + COMPACT_SLACK + 1;
    assert!(state.order.len() <= bound, "order {}", state.order.len());
    assert!(state.expiry.len() <= bound, "expiry {}", state.expiry.len());
}
