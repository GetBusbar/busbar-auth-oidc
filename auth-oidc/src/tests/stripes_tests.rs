// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A striped value reads as one value: every stripe holds every write once it returns.

use super::*;
use std::sync::Arc;

/// Every stripe's value, read straight from its lock.
fn each<T: Clone>(s: &Striped<T>) -> Vec<T> {
    s.stripes
        .iter()
        .map(|st| st.0.read().unwrap().clone())
        .collect()
}

#[test]
fn a_write_reaches_every_stripe_and_answers_the_last_stripes_result() {
    let s = Striped::with_stripes(0_u64, 8);
    assert_eq!(each(&s), vec![0; 8]);
    let mut calls = 0;
    let got = s.update(|v| {
        calls += 1;
        *v += 5;
        *v
    });
    assert_eq!(
        (got, calls),
        (5, 8),
        "once per stripe, the last one answered"
    );
    assert_eq!(each(&s), vec![5; 8]);
    assert_eq!(*s.read(), 5);
}

#[test]
fn concurrent_writers_leave_every_stripe_the_same() {
    let s = Striped::with_stripes(Vec::<u32>::new(), 16);
    std::thread::scope(|t| {
        for w in 0..8_u32 {
            let s = &s;
            t.spawn(move || {
                for i in 0..200 {
                    s.update(|v| v.push(w * 1000 + i));
                    s.update(|v| v.retain(|x| x % 3 != 0));
                    assert!(s.read().len() <= 8 * 200);
                }
            });
        }
    });
    let all = each(&s);
    assert!(all.windows(2).all(|w| w[0] == w[1]), "the stripes diverged");
    assert!(!all[0].is_empty());
}

#[test]
fn readers_on_many_threads_see_a_write_once_it_returns() {
    let s = Arc::new(Striped::new(0_u64));
    s.update(|v| *v = 7);
    let seen: Vec<u64> = (0..2 * MAX_STRIPES)
        .map(|_| {
            let s = Arc::clone(&s);
            std::thread::spawn(move || *s.read()).join().unwrap()
        })
        .collect();
    assert!(seen.iter().all(|v| *v == 7), "{seen:?}");
}

#[test]
fn the_stripe_count_is_a_power_of_two_within_the_cap() {
    let n = stripes();
    assert!(n.is_power_of_two() && n <= MAX_STRIPES, "{n}");
    assert_eq!(Striped::new(()).stripes.len(), n);
    assert_eq!(std::mem::align_of::<Stripe<u8>>(), 128);
}
