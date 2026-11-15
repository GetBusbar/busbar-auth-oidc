// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! NO COPY OF AN ISSUED TOKEN OUTLIVES ITS USE (AGREED Q24: the process-memory canary scan).
//!
//! Each case plants a canary unique to this run in the secret it hands the path, runs the path,
//! wipes and drops every copy the test itself made, and then reads the process's own memory for
//! the canary: every writable mapping `/proc/self/maps` lists, read through `/proc/self/mem` with
//! plain `std::fs`. A hit is a copy the path left behind: freed unwiped (heap residue, the old
//! block of a grown buffer) or still held. While the path runs, the facade's [`Watch`] allocator
//! also scans every block this thread frees for the canary, so a copy freed unwiped is counted
//! even when its memory is reused before the scan reads it. Nothing here needs the `unsafe`
//! keyword or an allocator of this crate's own: `Watch` is the SDK boundary's reviewed row.
//!
//! The tokens carry JSON escapes, which is what sends a decoder through a scratch buffer, and the
//! JWT parts fail late, after their bytes were decoded. Linux only: `/proc/self/mem` is.

use std::io::{Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
use std::time::Instant;

use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::cred::FormBody;
use busbar_contract::auth::LoginHttpResponse;
use busbar_contract::secure::{SecureString, SecureVec};
use busbar_plugin_test::Watch;
use zeroize::Zeroize;

use crate::fetch::Doc;
use crate::{Fetch, OidcModule};

/// The facade's watched system allocator: while a case holds it armed, every block the case's
/// thread frees is scanned for the case's canary.
#[global_allocator]
static WATCH: Watch = Watch::new();

/// A canary no other bytes of this process hold: a fixed prefix, then the process id, the clock
/// and a per-call count, in hex. It is written into one block sized for it up front and leaked
/// (the allocator's scan takes it `'static`), so the one copy the test keeps is at an address the
/// memory scan knows and skips.
fn canary() -> &'static str {
    const PREFIX: &[u8] = b"OIDC-WIPE-";
    const HEX: &[u8; 16] = b"0123456789abcdef";
    static CALLS: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64);
    let words = [
        u64::from(std::process::id()),
        nanos,
        CALLS.fetch_add(1, Ordering::SeqCst),
    ];
    let mut bytes = Vec::with_capacity(PREFIX.len() + words.len() * 16);
    bytes.extend_from_slice(PREFIX);
    for word in words {
        for nibble in (0..16_u32).rev() {
            bytes.push(HEX[((word >> (nibble * 4)) & 0xf) as usize]);
        }
    }
    // Filled to its capacity, so boxing it moves nothing.
    let bytes: &'static [u8] = Box::leak(bytes.into_boxed_slice());
    std::str::from_utf8(bytes).expect("the canary is ASCII")
}

/// `pieces` joined into one string allocated at its final size, so building it leaves no partial
/// copy behind (a grown string frees its old block unwiped).
fn joined(pieces: &[&str]) -> String {
    let mut s = String::with_capacity(pieces.iter().map(|p| p.len()).sum());
    for piece in pieces {
        s.push_str(piece);
    }
    s
}

/// Reads up to `buf.len()` bytes of this process's memory at `at`: as many as can be read.
fn read_at(mem: &mut std::fs::File, at: usize, buf: &mut [u8]) -> usize {
    if mem.seek(SeekFrom::Start(at as u64)).is_err() {
        return 0;
    }
    let mut got = 0;
    while got < buf.len() {
        match mem.read(&mut buf[got..]) {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    got
}

/// Where this process's memory holds `canary` now, other than the canary's own block: each hit's
/// address and the mapping it lies in. Residue can only sit in writable memory (the heap,
/// anonymous mappings, thread stacks, data), so the `rw` mappings are read. A mapping, or the rest
/// of one, that cannot be read through `/proc/self/mem` (gone meanwhile, or not readable there)
/// is skipped.
fn residue(canary: &'static str) -> Vec<String> {
    let needle = canary.as_bytes();
    let own = needle.as_ptr() as usize;
    let maps = std::fs::read_to_string("/proc/self/maps").expect("read /proc/self/maps");
    let mut mem = std::fs::File::open("/proc/self/mem").expect("open /proc/self/mem");
    // The scan's own buffer is wiped after each read, so it keeps nothing it read; a hit inside
    // it is the read itself, not residue.
    let mut buf = SecureVec::zeroed(1 << 20);
    let scratch = buf.as_ptr() as usize..buf.as_ptr() as usize + buf.len();
    let mut hits = Vec::new();
    for line in maps.lines() {
        let mut fields = line.split_whitespace();
        let (Some(range), Some(perms)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !perms.starts_with("rw") {
            continue;
        }
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        let (Ok(start), Ok(end)) = (
            usize::from_str_radix(start, 16),
            usize::from_str_radix(end, 16),
        ) else {
            continue;
        };
        // After the permissions: offset, device, inode, then the path (none for anonymous).
        let name = fields.nth(3).unwrap_or("[anonymous]");
        let mut at = start;
        while at < end {
            let want = (end - at).min(buf.len());
            let got = read_at(&mut mem, at, &mut buf[..want]);
            for (i, window) in buf[..got].windows(needle.len()).enumerate() {
                let hit = at + i;
                let in_scratch = hit < scratch.end && hit + needle.len() > scratch.start;
                if window[0] == needle[0] && window == needle && hit != own && !in_scratch {
                    hits.push(format!("{hit:#x} in {name}"));
                }
            }
            buf[..got].zeroize();
            if got < want {
                break;
            }
            // Consecutive reads overlap by one byte less than the canary, so a copy straddling
            // two of them is still read whole.
            at += if at + got < end {
                got - (needle.len() - 1)
            } else {
                got
            };
        }
    }
    hits.sort();
    hits.dedup();
    hits
}

/// A `Fetch` with no network: the bodies below never reach a fetch.
struct NoNet;

impl Fetch for NoNet {
    fn caller(&self) -> Option<Ticket> {
        None
    }

    fn get(&mut self, _doc: Doc, _url: &str) -> Poll<Result<String, String>> {
        Poll::Ready(Err("no network in this test".to_string()))
    }

    fn post(&mut self, _url: &str, _form: &FormBody) -> Poll<Result<LoginHttpResponse, String>> {
        Poll::Ready(Err("no network in this test".to_string()))
    }
}

/// The detectors themselves: the memory scan finds a live copy where it is and nothing once it is
/// wiped, and the allocator's scan counts a block freed unwiped and not one wiped first.
#[test]
fn the_scans_find_a_held_copy_and_an_unwiped_free_and_not_a_wiped_one() {
    let held_canary = canary();
    let mut held = joined(&["held:", held_canary]);
    let at = held.as_ptr() as usize + "held:".len();
    let hits = residue(held_canary);
    assert!(
        hits.len() == 1 && hits[0].starts_with(&format!("{at:#x} in ")),
        "the held copy at {at:#x}, and only it: {hits:?}"
    );
    held.zeroize();
    drop(held);
    assert_eq!(
        residue(held_canary),
        Vec::<String>::new(),
        "a wiped copy leaves nothing"
    );

    let unwiped = canary();
    let freed = WATCH.armed_here(unwiped.as_bytes(), || {
        drop(joined(&["freed:", unwiped]));
    });
    assert_eq!(freed.blocks_containing_canary, 1, "{freed:?}");
    let wiped = canary();
    let freed = WATCH.armed_here(wiped.as_bytes(), || {
        drop(SecureString::from(joined(&["freed:", wiped])));
    });
    assert_eq!(freed.blocks_containing_canary, 0, "{freed:?}");
}

#[test]
fn reading_a_token_response_leaves_no_copy_of_a_token() {
    // Each body must reach and pass through `TokenResponse::parse`: the answer is pinned (its
    // class, for a refused body) so an early return cannot keep this green.
    const REJECT: &str = "Ready(Ok(Reject))";
    const MALFORMED: &str =
        r#"Ready(Err("token response: a field is missing or has the wrong type (line 1, column "#;
    const WITHHELD: &str = r#"; the decoder's text is withheld)"))"#;
    for case in 0..5 {
        let c = canary();
        let (body, expected) = match case {
            0 => (
                joined(&[
                    r#"{"id_token":""#,
                    c,
                    r#"\n"#,
                    c,
                    r#"é\"tail","token_type":"Bearer"}"#,
                ]),
                REJECT,
            ),
            1 => (
                joined(&[
                    r#"{"access_token":""#,
                    c,
                    r#"\/at","refresh_token":""#,
                    c,
                    r#"\\rt","id_token":""#,
                    c,
                    r#"😀"}"#,
                ]),
                REJECT,
            ),
            2 => (
                joined(&[r#"{"id_token":""#, c, r#"\t","id_token":""#, c, r#"\t"}"#]),
                MALFORMED,
            ),
            3 => (joined(&[r#"{"id_token":""#, c, r#"\ud800"}"#]), MALFORMED),
            _ => (
                joined(&[
                    r#"{""#,
                    c,
                    r#"A":{"nested":""#,
                    c,
                    r#"\n"},"id_token":""#,
                    c,
                    r#"\t"}"#,
                ]),
                REJECT,
            ),
        };
        let module = OidcModule::new(
            &crate::open::config(r#"{"issuer":"https://idp.example","audience":"aud"}"#)
                .expect("settings"),
        );
        let mut resp = LoginHttpResponse { status: 200, body };
        let mut answered = String::new();
        let freed = WATCH.armed_here(c.as_bytes(), || {
            let answer = module.identity_from_token_response(
                &resp,
                1_900_000_000,
                Instant::now(),
                &mut NoNet,
            );
            answered = format!("{answer:?}");
            drop(answer);
        });
        // The test's own copy, the body it planted, is wiped before the scan.
        resp.body.zeroize();
        drop(resp);
        drop(module);
        if expected == REJECT {
            assert_eq!(answered, REJECT, "case {case}");
        } else {
            assert!(
                answered.starts_with(MALFORMED) && answered.ends_with(WITHHELD),
                "case {case}: {answered}"
            );
        }
        assert_eq!(
            freed.blocks_containing_canary, 0,
            "case {case}: an unwiped token copy was freed: {freed:?}"
        );
        assert_eq!(
            residue(c),
            Vec::<String>::new(),
            "case {case}: a token copy outlived the read"
        );
    }
}

/// A late invalid signature must also wipe the payload decoded before it, and a late base64 error
/// must wipe bytes the decoder wrote before it met the malformed suffix.
#[test]
fn malformed_jwt_parts_leave_no_copy_of_their_decoded_bytes() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256"}"#);
    for case in 0..4 {
        let c = canary();
        // The decoded bytes carry the canary; the token carries only their base64.
        let decoded = SecureVec::from(c.as_bytes().repeat(8));
        let payload = URL_SAFE_NO_PAD.encode(decoded.as_slice());
        drop(decoded);
        let token = match case {
            0 => format!("{header}.{payload}.!"),
            1 | 3 => format!("{header}.{payload}AAAA!AAA.c2ln"),
            _ => format!("{header}.e30.{payload}AAAA!AAA"),
        };
        let freed = WATCH.armed_here(c.as_bytes(), || {
            if case == 3 {
                assert!(crate::jwt::payload(&token).is_none(), "case {case}");
            } else {
                assert!(crate::jwt::split(&token).is_err(), "case {case}");
            }
        });
        assert_eq!(
            freed.blocks_containing_canary, 0,
            "case {case}: unwiped decoded bytes were freed: {freed:?}"
        );
        assert_eq!(
            residue(c),
            Vec::<String>::new(),
            "case {case}: decoded bytes outlived the refusal"
        );
    }
}

#[test]
fn dropping_the_token_request_leaves_no_copy_of_its_code_or_verifier() {
    let module = OidcModule::new(
        &crate::open::config(
            r#"{"issuer":"https://idp.example","audience":"aud","token_endpoint":"https://idp.example/token"}"#,
        )
        .expect("settings"),
    );
    let c = canary();
    let freed = WATCH.armed_here(c.as_bytes(), || {
        let request = module.token_exchange(
            Some(c),
            Some("https://app.example/callback"),
            Some(c),
            None,
            Instant::now(),
            &mut NoNet,
        );
        assert!(matches!(request, crate::Step::Ready(Ok(Some(_)))));
        drop(request);
    });
    drop(module);
    assert_eq!(
        freed.blocks_containing_canary, 0,
        "an unwiped code or verifier copy was freed: {freed:?}"
    );
    assert_eq!(
        residue(c),
        Vec::<String>::new(),
        "a code or verifier copy outlived the request"
    );
}
