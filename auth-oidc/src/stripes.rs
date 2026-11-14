// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! READ-MOSTLY STATE, ONE COPY PER THREAD STRIPE: what every request reads and almost nothing
//! writes (the opened module every verify reads, replaced only by a `refresh`).
//!
//! A read lock is a read-modify-write of the lock's own word, so one `RwLock` that every core
//! reads on every request moves its cache line from core to core on each read (a coherence miss
//! per request once several cores serve one instance). Here each thread reads the stripe it was
//! dealt, on its own cache line, and a write is applied to every stripe in turn, writers in one
//! order (a writer lock), so every stripe holds the same value once the write returns.
//!
//! No `thread_local!` here carries a destructor (a thread's stripe is a plain number), so nothing
//! is left registered when a dropped-in build is unloaded.

use std::cell::Cell;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard};

/// The most stripes a value is copied into.
const MAX_STRIPES: usize = 16;

/// One stripe, on a cache line (128 bytes: the line pair x86 prefetches together, and Apple
/// silicon's line) of its own.
#[repr(align(128))]
struct Stripe<T>(RwLock<T>);

/// A value copied into one stripe per thread group ([`stripes`]): read under the reading
/// thread's own stripe's lock, written into every stripe.
pub(crate) struct Striped<T> {
    stripes: Box<[Stripe<T>]>,
    /// Writers in one order, so the stripes see the same writes in the same order.
    writer: Mutex<()>,
}

/// How many stripes a value is copied into: the machine's parallelism, as a power of two, at
/// most [`MAX_STRIPES`] (read once per process).
fn stripes() -> usize {
    static COUNT: OnceLock<usize> = OnceLock::new();
    *COUNT.get_or_init(|| {
        std::thread::available_parallelism()
            .map_or(1, std::num::NonZero::get)
            .clamp(1, MAX_STRIPES)
            .next_power_of_two()
    })
}

/// This thread's stripe number, dealt round-robin as a thread first reads one (so the threads of
/// a runtime spread over the stripes evenly).
fn dealt() -> usize {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! {
        static DEALT: Cell<usize> = const { Cell::new(usize::MAX) };
    }
    DEALT
        .try_with(|d| {
            let mut n = d.get();
            if n == usize::MAX {
                n = NEXT.fetch_add(1, Ordering::Relaxed) % MAX_STRIPES;
                d.set(n);
            }
            n
        })
        .unwrap_or(0)
}

impl<T: Clone> Striped<T> {
    /// `value` in every stripe.
    pub(crate) fn new(value: T) -> Self {
        Self::with_stripes(value, stripes())
    }

    /// `value` in `count` stripes (`count` a power of two).
    fn with_stripes(value: T, count: usize) -> Self {
        debug_assert!(count.is_power_of_two());
        #[expect(
            clippy::disallowed_methods,
            reason = "boot: the stripes are built once, when the instance opens"
        )]
        let stripes = std::iter::repeat_n(value, count)
            .map(|v| Stripe(RwLock::new(v)))
            .collect();
        Self {
            stripes,
            writer: Mutex::new(()),
        }
    }

    /// The value, read under this thread's stripe's lock.
    pub(crate) fn read(&self) -> RwLockReadGuard<'_, T> {
        let i = dealt() & (self.stripes.len() - 1);
        self.stripes[i]
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Apply `f` to every stripe, one at a time (never two held at once), after every earlier
    /// write: `f` must make every stripe the same, given stripes that are the same. Answers what
    /// `f` answered on the last stripe.
    pub(crate) fn update<R>(&self, mut f: impl FnMut(&mut T) -> R) -> R {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let (last, rest) = self
            .stripes
            .split_last()
            .unwrap_or_else(|| unreachable!("a striped value has at least one stripe"));
        for s in rest {
            f(&mut s.0.write().unwrap_or_else(PoisonError::into_inner));
        }
        f(&mut last.0.write().unwrap_or_else(PoisonError::into_inner))
    }
}

#[cfg(test)]
#[path = "tests/stripes_tests.rs"]
mod tests;
