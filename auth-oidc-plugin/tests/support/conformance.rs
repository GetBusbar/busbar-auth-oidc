// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `conformance.rs`'s support: the shared host double (`shared.rs`), plus the held host clock, the
//! carrier variants, the IdP's observation and pacing controls, the linked and dropped-in arms and
//! the login ops only the conformance suite drives.

use std::ops::Deref;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use busbar_contract::abi::auth::{
    slot, BeginLoginIn, BeginLoginOut, CompleteLoginIn, IdentifyOut, IdentityBuf,
    IDENTITY_BUF_BYTES, IDENTITY_GROUPS,
};
use busbar_contract::abi::mechanism::call::{AbiStr, Outcome, Span, BLOB_OCTETS};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, ReleaseIn};
use busbar_plugin_loader::dispatch::kinds::auth::Auth;
use busbar_plugin_loader::dispatch::{
    in_head, load_dropped_bytes, load_linked, out_head, Dispatcher, Frame, LinkedRow, LoadError,
    Plugin,
};

#[path = "shared.rs"]
mod shared;
pub use shared::*;

/// A fixed host monotonic (or wall) reading for a test holding [`serial`]; restored even on panic.
pub struct HeldClock;

impl HeldClock {
    pub fn at(mono_ns: u64) -> Self {
        Self::set(mono_ns);
        Self
    }

    pub fn set(mono_ns: u64) {
        *shared::CLOCK_MONO.lock().unwrap() = Some(mono_ns);
    }

    /// The host's wall clock held at `wall_ns`, whatever the process clock reads: what proves the
    /// plugin judges at the HOST clock.
    pub fn wall_at(wall_ns: u64) -> Self {
        *shared::CLOCK_WALL.lock().unwrap() = Some(wall_ns);
        Self
    }
}

impl Drop for HeldClock {
    fn drop(&mut self) {
        *shared::CLOCK_MONO.lock().unwrap() = None;
        *shared::CLOCK_WALL.lock().unwrap() = None;
    }
}

/// The host clock reads so far (every test that binds holds [`serial`], so they are its own).
pub fn clock_reads() -> u32 {
    shared::CLOCK_READS.load(Ordering::SeqCst)
}

/// Security established by the scripted carrier, independent of the requested URL.
#[derive(Clone, Copy, Debug)]
pub enum CarrierSecurity {
    Unavailable,
    Insecure,
    Secure,
}

impl CarrierSecurity {
    /// What a carrier of this security establishes.
    fn established(self) -> Carrier {
        Carrier {
            facts: !matches!(self, Self::Unavailable),
            secure: matches!(self, Self::Secure),
        }
    }
}

impl Idp {
    pub fn with_carrier(key: &Issuer, security: CarrierSecurity) -> Arc<Self> {
        Self::with_established(key, security.established())
    }

    /// Fail the next body read with the connector's timeout, after delivering the response head.
    pub fn timeout_body(&self, path: &str) {
        self.answers
            .lock()
            .unwrap()
            .get_mut(path)
            .expect("configured provider response")
            .timeout_body = true;
    }

    /// How long a reply's first read pends before the op's ticket is woken.
    pub fn pend_for(&self, delay: Duration) {
        *self.delay.lock().unwrap() = delay;
    }

    /// Hold this path's first reply read until the returned guard is dropped, including unwind.
    pub fn hold_reads(&self, path: &str) -> ReadHold<'_> {
        let mut held = self.read_hold.lock().unwrap();
        assert!(held.is_none(), "only one controlled reply path at a time");
        *held = Some((path.to_owned(), Vec::new()));
        ReadHold(self)
    }

    /// Wake the real driver for the controlled reply without releasing its read hold.
    pub fn wake_held_reads(&self) -> usize {
        let wakes = self
            .read_hold
            .lock()
            .unwrap()
            .as_ref()
            .map(|(_, wakes)| wakes.clone())
            .unwrap_or_default();
        let count = wakes.len();
        let wake = self.wake.lock().unwrap().clone().expect("bound IdP");
        for (caller, ticket) in wakes {
            wake(caller, ticket);
        }
        count
    }

    pub fn read_is_held(&self) -> bool {
        self.read_hold
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|(_, wakes)| !wakes.is_empty())
    }

    /// The requests to `path`.
    pub fn sent_to(&self, path: &str) -> Vec<Sent> {
        self.sent().into_iter().filter(|s| s.path == path).collect()
    }

    /// `(connection, waking ticket)` of every first read, in order.
    pub fn woken(&self) -> Vec<(u64, u64)> {
        self.woken.lock().unwrap().clone()
    }

    /// How many reads answered PENDING.
    pub fn pended(&self) -> u32 {
        self.pended.load(Ordering::SeqCst)
    }

    /// How many reply body bytes the plugin has read from this IdP.
    pub fn served(&self) -> u64 {
        self.served.load(Ordering::SeqCst)
    }

    /// Every declared diagnostic the door raised, in order (`name severity text`).
    pub fn diags(&self) -> Vec<String> {
        self.diags.lock().unwrap().clone()
    }

    /// Refuse every open on `need`, as the host's destination guard refuses an address.
    pub fn refuse(&self, need: u32) {
        self.refused.lock().unwrap().insert(need);
    }

    /// Every need the loader declared, as it declared it, sorted.
    pub fn declared(&self) -> Vec<String> {
        let mut d = self.declared.lock().unwrap().clone();
        d.sort();
        d
    }

    pub fn connection_is_open(&self, connection: u64) -> bool {
        self.reads.lock().unwrap().contains_key(&connection)
    }

    /// Pause one executing connector read until released; no IdP lock is held while paused.
    pub fn pause_next_read(&self) -> (std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        *self.read_pause.lock().unwrap() = Some((entered_tx, resume_rx));
        (entered_rx, resume_tx)
    }
}

/// Releases controlled replies before a scoped caller is joined, even if an assertion panics.
pub struct ReadHold<'a>(&'a Idp);

impl Drop for ReadHold<'_> {
    fn drop(&mut self) {
        let held = self.0.read_hold.lock().unwrap().take();
        if let Some((_, wakes)) = held {
            let wake = self.0.wake.lock().unwrap().clone().expect("bound IdP");
            for (caller, ticket) in wakes {
                wake(caller, ticket);
            }
        }
    }
}

/// THE LINKED ROW: the door and the Statement it states.
pub fn row() -> LinkedRow {
    LinkedRow::of(busbar_auth_oidc_plugin::door).expect("the door states itself")
}

/// Which door.
pub enum Arm<'a> {
    /// The logic crate's door, linked.
    Linked,
    /// A cdylib's bytes, admitted against a stated Statement.
    Dropped { lib: &'a [u8], stated: &'a [u8] },
}

/// One door bound to a dispatcher serving the host's clock and to the IdP `idp` as its connection
/// table.
pub struct Bound {
    door: Door,
    pub idp: Arc<Idp>,
}

impl Deref for Bound {
    type Target = Door;

    fn deref(&self) -> &Door {
        &self.door
    }
}

/// Loads `arm` as `kind` through `load_dropped_bytes` for refusal checks.
pub fn bind_as<K: busbar_plugin_loader::dispatch::Kind>(
    arm: &Arm<'_>,
    idp: &Arc<Idp>,
) -> (Arc<Dispatcher>, Result<Plugin<K>, LoadError>) {
    bind_with::<K>(idp, |bind| match arm {
        Arm::Linked => load_linked::<K>(&row(), bind),
        Arm::Dropped { lib, stated } => {
            load_dropped_bytes::<K>(lib, "busbar-auth-oidc", stated, bind)
        }
    })
}

/// `arm` bound to `idp`.
pub fn bind(arm: &Arm<'_>, idp: &Arc<Idp>) -> Bound {
    let (dispatcher, plugin) = bind_as::<Auth>(arm, idp);
    Bound {
        door: Door {
            dispatcher,
            plugin: plugin.expect("the door loads"),
        },
        idp: idp.clone(),
    }
}

fn abi_str(s: &str) -> AbiStr {
    AbiStr {
        ptr: s.as_ptr(),
        len: s.len(),
    }
}

/// The plugin memory `s` names, as text (valid until its lease is released).
fn text(s: AbiStr) -> String {
    if s.ptr.is_null() {
        return String::new();
    }
    // SAFETY: the door answered `s` READY under a lease the caller has not released yet.
    String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(s.ptr, s.len) }).into_owned()
}

impl Bound {
    /// `verify` of `credential` with the request's facts stating `timestamp` (unix seconds).
    pub fn verify_at(&self, credential: Option<&str>, timestamp: u64) -> String {
        self.identify(
            slot::VERIFY,
            |out_buf| verify_in_at(credential, out_buf, timestamp),
            (IDENTITY_BUF_BYTES, IDENTITY_GROUPS),
        )
    }

    /// `verify` with explicit request time and capacity, including the exact short-buffer recall.
    pub fn verify_at_with_cap(
        &self,
        credential: Option<&str>,
        timestamp: u64,
        cap: Option<(usize, u32)>,
    ) -> String {
        self.identify(
            slot::VERIFY,
            |out_buf| verify_in_at(credential, out_buf, timestamp),
            cap.unwrap_or((IDENTITY_BUF_BYTES, IDENTITY_GROUPS)),
        )
    }

    /// `begin_login` for the core's `state`, `challenge` and `nonce`: the authorize URL, or the
    pub fn begin(&self, redirect: &str, state: &str, challenge: &str, nonce: &str) -> String {
        let mut i: BeginLoginIn = z();
        i.head = in_head();
        i.redirect_uri = abi_str(redirect);
        i.state = abi_str(state);
        i.nonce = abi_str(nonce);
        i.code_challenge = abi_str(challenge);
        let mut o: BeginLoginOut = z();
        o.head = out_head();
        let ticket = self.dispatcher.mint(0).expect("a ticket");
        let done = self.submit(ticket, slot::BEGIN_LOGIN, i, o);
        self.dispatcher.recycle(ticket);
        let (Outcome::Ready, Some(f)) = (done.outcome, done.frame.as_ref()) else {
            return format!("{:?} {}", done.outcome, error_of(done.error.as_deref()));
        };
        assert_ne!(done.lease, 0, "redirect begin returns a leased URL");
        assert!(done.error.is_none());
        let line = format!("shape {} {}", f.out.shape, text(f.out.authorize_url));
        let mut r: ReleaseIn = z();
        r.head = in_head();
        r.lease = done.lease;
        let released = self
            .plugin
            .call(life::RELEASE, &mut Frame::new(r, out_head()));
        assert_eq!(released.outcome, Outcome::Ready);
        assert_eq!(released.lease, 0);
        assert!(released.error.is_none());
        format!("{line} (release {:?})", released.outcome)
    }

    /// `complete_login` of the callback's `code`, with the host's starting buffers or `cap`.
    pub fn complete(
        &self,
        code: &str,
        (state, nonce): (&str, &str),
        redirect: &str,
        verifier: &str,
        cap: Option<(usize, u32)>,
    ) -> String {
        self.complete_after_short(code, (state, nonce), redirect, verifier, cap, || {})
    }

    /// Complete a login, changing host state only after the first actual short-buffer answer.
    pub fn complete_after_short(
        &self,
        code: &str,
        (state, nonce): (&str, &str),
        redirect: &str,
        verifier: &str,
        cap: Option<(usize, u32)>,
        after_short: impl FnOnce(),
    ) -> String {
        self.identify_after_short(
            slot::COMPLETE_LOGIN,
            |out_buf| {
                let mut i: CompleteLoginIn = z();
                i.head = in_head();
                i.code = blob(code.as_bytes(), BLOB_OCTETS);
                i.state = abi_str(state);
                i.nonce = abi_str(nonce);
                i.redirect_uri = abi_str(redirect);
                i.code_verifier = blob(verifier.as_bytes(), BLOB_OCTETS);
                i.out_buf = out_buf;
                i
            },
            cap.unwrap_or((IDENTITY_BUF_BYTES, IDENTITY_GROUPS)),
            after_short,
        )
    }
}

/// A host identity buffer over `bytes` and `groups`.
pub fn identity_buf(bytes: &mut [u8], groups: &mut [Span]) -> IdentityBuf {
    IdentityBuf {
        buf: bytes.as_mut_ptr(),
        buf_cap: bytes.len(),
        groups: groups.as_mut_ptr(),
        groups_cap: groups.len() as u32,
        _reserved: 0,
    }
}

/// A `verify` made with NO ticket (`Plugin::call`): a call that may not pend.
pub fn verify_ticketless(p: &Plugin<Auth>, credential: Option<&str>) -> String {
    let (mut bytes, mut groups) = (
        vec![0_u8; IDENTITY_BUF_BYTES],
        vec![z::<Span>(); IDENTITY_GROUPS as usize],
    );
    let mut out: IdentifyOut = z();
    out.head = out_head();
    let mut f = Frame::new(
        verify_in(credential, identity_buf(&mut bytes, &mut groups)),
        out,
    );
    let called = p.call(slot::VERIFY, &mut f);
    match called.outcome {
        Outcome::Ready => format!("verdict {}", f.out.verdict),
        other => format!("{other:?} {}", error_of(called.error.as_deref())),
    }
}

/// A `verify` of the raw `credential` bytes made with NO ticket: `(verdict, decision, strip_len)`,
pub fn verify_ticketless_raw(
    p: &Plugin<Auth>,
    credential: &[u8],
) -> Result<(u32, u32, u32), Outcome> {
    let (mut bytes, mut groups) = (
        vec![0_u8; IDENTITY_BUF_BYTES],
        vec![z::<Span>(); IDENTITY_GROUPS as usize],
    );
    let mut out: IdentifyOut = z();
    out.head = out_head();
    let mut i = verify_in(None, identity_buf(&mut bytes, &mut groups));
    i.credential = blob(credential, BLOB_OCTETS);
    let mut f = Frame::new(i, out);
    let called = p.call(slot::VERIFY, &mut f);
    match called.outcome {
        Outcome::Ready => Ok((f.out.verdict, f.out.decision, f.out.strip_len)),
        other => Err(other),
    }
}
