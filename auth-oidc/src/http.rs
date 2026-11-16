// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What every request to the identity provider has in common: its error numbers, how an unreached destination and a
//! non-2xx answer become a `Fail`, and the `Retry-After` the provider states.
//!
//! No secret reaches a Fail text or a log line: a refusal names the endpoint's role, the status and (for a token
//! endpoint) its RFC 6749 `error` code as a short plain word, never a body, a URL path or a query.

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use busbar_plugin_abi::fail::{fact, failed, refused, Fail};
use busbar_plugin_abi::host::level;
use busbar_plugin_abi::need::need::NeedErr;

use crate::io::{Answer, Io};

/// The error numbers this plugin's Fails and log lines carry (D_ERRORS, PLUGIN-ERROR-CODES r4); their docs text is
/// `docs/diagnostics.json` (C-ERRORS). The number is the one the 1.5.5 diagnostic already had.
pub const ERRORS: &[u16] = &[errors::DESTINATION_REFUSED];

/// The numbers in [`ERRORS`], by name.
pub mod errors {
    /// An OIDC discovery, key-set or token endpoint was refused by the host's destination guard.
    pub const DESTINATION_REFUSED: u16 = 4031;
}

/// The headers of a discovery or key-set request.
pub(crate) const JSON_HEADERS: &[(&str, &[u8])] = &[("accept", b"application/json")];

/// The headers of the token request: a form body, a JSON answer.
pub(crate) const FORM_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/x-www-form-urlencoded"),
    ("accept", b"application/json"),
];

/// The largest body any of these requests may answer.
pub(crate) const MAX_BODY: u64 = 1 << 20;

/// The destination refusals already raised as the declared diagnostic: each is raised once per instance, not once
/// per request.
#[derive(Default)]
pub(crate) struct Reports {
    raised: Mutex<HashSet<String>>,
}

impl Reports {
    /// Whether the refusal `why` is met for the first time by this instance.
    fn first(&self, why: &str) -> bool {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(why.to_owned())
    }

    /// The Fail for a request whose destination was not reached (or that the host refused to reach). A refusal by
    /// the host's guard is also raised once as the declared diagnostic, naming the host and the endpoint's role.
    pub(crate) fn unreached<I: Io>(&self, io: &I, e: NeedErr, what: &str, url: &str) -> Fail {
        let fail = Fail::from(e);
        if e != NeedErr::Denied {
            return fail;
        }
        let host = url::Url::parse(url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_owned))
            .unwrap_or_else(|| String::from("?"));
        let line = format!(
            "the {what} endpoint at host {host} was refused by the host's destination guard"
        );
        if self.first(&line) {
            io.log(level::WARN, errors::DESTINATION_REFUSED, &line);
        }
        fail.with_error(errors::DESTINATION_REFUSED)
    }
}

/// The Fail for a provider that answered, but not a 2xx. 408, 429 and 5xx are the provider not serving ([`outage`]); a
/// 4xx is the provider declining the request (REFUSED).
pub(crate) fn status_fail(what: &str, answer: &Answer, code: Option<&str>, now_s: u64) -> Fail {
    if answer.status == 408 || answer.status == 429 || answer.status >= 500 {
        return outage(what, answer, code, now_s);
    }
    Fail::refused_because(
        refused::R_DENIED,
        format!(
            "the {what} endpoint refused the request ({})",
            named(answer, code)
        ),
    )
}

/// The provider not serving: FAILED `F_UPSTREAM` with the provider's status as `FACT_BACKEND_STATUS` and its
/// `Retry-After`, when it sent one, as `FACT_RETRY_AFTER_S` (core clamps and shows it, IF section 8.3 login outcomes).
pub(crate) fn outage(what: &str, answer: &Answer, code: Option<&str>, now_s: u64) -> Fail {
    let mut fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!(
            "the {what} endpoint is not serving ({})",
            named(answer, code)
        ),
    )
    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(answer.status));
    if let Some(secs) = answer
        .header("retry-after")
        .and_then(|v| retry_after_at(v, now_s))
    {
        fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, secs);
    }
    fail
}

/// The status (and the error code, when it is a plain word) as a Fail text names them.
fn named(answer: &Answer, code: Option<&str>) -> String {
    match code {
        Some(c) => format!("status {}, error {c}", answer.status),
        None => format!("status {}", answer.status),
    }
}

/// Whether `code` is a short plain word (an RFC 6749 error code), safe to put in a Fail text or a log line.
pub(crate) fn plain_word(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// A `Retry-After` `delay-seconds` value (RFC 9110 §10.2.3).
fn retry_after_s(value: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?.trim();
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return Some(text.parse().unwrap_or(u64::MAX));
    }
    None
}

/// A `Retry-After` header as seconds from `now_s`: seconds as stated, or the IMF-fixdate's distance from now.
pub(crate) fn retry_after_at(value: &[u8], now_s: u64) -> Option<u64> {
    if let Some(secs) = retry_after_s(value) {
        return Some(secs);
    }
    let text = std::str::from_utf8(value).ok()?.trim();
    http_date(text).map(|at| at.saturating_sub(now_s))
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) as epoch seconds.
fn http_date(text: &str) -> Option<u64> {
    let mut parts = text.split_whitespace();
    let _weekday = parts.next()?;
    let day: u64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: u64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':');
    let hour: u64 = clock.next()?.parse().ok()?;
    let minute: u64 = clock.next()?.parse().ok()?;
    let second: u64 = clock.next()?.parse().ok()?;
    if parts.next()? != "GMT" || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60
    {
        return None;
    }
    Some(days_from_civil(year, month, day)? * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// Days from 1970-01-01 to the civil date (proleptic Gregorian), `None` before 1970.
fn days_from_civil(year: u64, month: u64, day: u64) -> Option<u64> {
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe).checked_sub(719_468)
}
