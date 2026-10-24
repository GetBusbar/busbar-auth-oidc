// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Shared HTTP constants, outage/refusal mapping, and `Retry-After` parsing for IdP requests.
//! Failures name endpoint role, status, and allowlisted RFC 6749 error codes only (never bodies or paths).

use std::collections::HashSet;
use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::fail::{fact, failed, Fail};
use busbar_plugin_sdk::host::level;
use busbar_plugin_sdk::typed::NeedErr;
use time::format_description::BorrowedFormatItem;
use time::macros::format_description;
use time::parsing::Parsed;
use time::{Date, Month, Time, UtcDateTime};

use crate::io::{Answer, Io};

/// Diagnostic error numbers emitted by this plugin.
pub const ERRORS: &[u16] = &[errors::DESTINATION_REFUSED];

/// Named diagnostic error codes.
pub mod errors {
    /// An OIDC discovery, key-set, or token endpoint was refused by the host destination guard.
    pub const DESTINATION_REFUSED: u16 = 4031;
}

pub(crate) const JSON_HEADERS: &[(&str, &[u8])] = &[("accept", b"application/json")];

pub(crate) const JWKS_HEADERS: &[(&str, &[u8])] =
    &[("accept", b"application/jwk-set+json, application/json")];

pub(crate) const FORM_HEADERS: &[(&str, &[u8])] = &[
    ("content-type", b"application/x-www-form-urlencoded"),
    ("accept", b"application/json"),
];

pub(crate) const MAX_BODY: u64 = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Endpoint {
    Discovery,
    KeySet,
    Token,
}

impl Endpoint {
    fn name(self) -> &'static str {
        match self {
            Self::Discovery => "discovery",
            Self::KeySet => "key-set",
            Self::Token => "token",
        }
    }
}

/// Deduplicates `DESTINATION_REFUSED` warning logs per endpoint role.
#[derive(Default)]
pub(crate) struct Reports {
    raised: Mutex<HashSet<Endpoint>>,
}

impl Reports {
    fn first(&self, endpoint: Endpoint) -> bool {
        self.raised
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(endpoint)
    }

    pub(crate) fn unreached<I: Io>(
        &self,
        io: &I,
        e: NeedErr,
        endpoint: Endpoint,
        url: &str,
    ) -> Fail {
        let fail = Fail::from(e);
        let name = endpoint.name();
        if e != NeedErr::Denied {
            let text = format!("the {name} endpoint could not be reached: {}", fail.text());
            io.log(level::WARN, 0, &text);
            return if matches!(e, NeedErr::Absent | NeedErr::Taken) {
                Fail::refused_because(fail.code(), text)
            } else {
                Fail::failed_because(fail.code(), text)
            };
        }
        if self.first(endpoint) {
            let parsed = url::Url::parse(url).ok();
            let host = parsed.as_ref().and_then(url::Url::host_str).unwrap_or("?");
            let line = format!(
                "the {name} endpoint at host {host} was refused by the host's destination guard"
            );
            io.log(level::WARN, errors::DESTINATION_REFUSED, &line);
        }
        fail.with_error(errors::DESTINATION_REFUSED)
    }
}

pub(crate) fn outage(endpoint: Endpoint, answer: &Answer, code: Option<&str>, now_s: u64) -> Fail {
    let name = endpoint.name();
    let fail = Fail::failed_because(
        failed::F_UPSTREAM,
        format!(
            "the {name} endpoint is not serving ({})",
            named(answer, code)
        ),
    )
    .with_fact(fact::FACT_BACKEND_STATUS, u64::from(answer.status));
    with_retry_after(fail, answer, now_s)
}

pub(crate) fn with_retry_after(mut fail: Fail, answer: &Answer, now_s: u64) -> Fail {
    let retry_after = answer
        .headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("retry-after"));
    let clock = i64::try_from(now_s)
        .ok()
        .filter(|&s| crate::claims::clock_or_fail_closed(s) != i64::MAX)
        .map(|_| now_s);
    if let Some(secs) = retry_after.and_then(|(_, v)| retry_after_at(v, clock)) {
        fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, secs);
    }
    fail
}

fn named(answer: &Answer, code: Option<&str>) -> String {
    match code {
        Some(c) => format!("status {}, error {c}", answer.status),
        None => format!("status {}", answer.status),
    }
}

/// Parse `Retry-After` (RFC 9110 §10.2.3) as delay-seconds or seconds from `now_s` (floored at 0).
pub(crate) fn retry_after_at(value: &[u8], now_s: Option<u64>) -> Option<u64> {
    let text = std::str::from_utf8(value).ok()?.trim_matches([' ', '\t']);
    if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
        return Some(text.parse().unwrap_or(u64::MAX));
    }
    let now_s = now_s?;
    let at = http_date(text, now_s)?;
    Some(u64::try_from(at).unwrap_or(0).saturating_sub(now_s))
}

// RFC 9110 §5.6.7 HTTP-date formats as Unix seconds.
fn http_date(text: &str, now_s: u64) -> Option<i64> {
    // The fixed widths keep the four-digit year unsigned.
    let format: &[BorrowedFormatItem<'_>] = match text.as_bytes() {
        [_, _, _, b',', ..] if text.len() == 29 => format_description!(
            "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
        ),
        [_, _, _, b' ', ..] if text.len() == 24 => format_description!(
            "[weekday repr:short] [month repr:short] [day padding:space] [hour]:[minute]:[second] [year]"
        ),
        _ => format_description!(
            "[weekday repr:long], [day]-[month repr:short]-[year repr:last_two] [hour]:[minute]:[second] GMT"
        ),
    };
    let mut parsed = Parsed::new();
    if !parsed.parse_items(text.as_bytes(), format).ok()?.is_empty() {
        return None;
    }

    let month = parsed.month()?;
    let day = parsed.day()?.get();
    let (hour, minute, second) = (parsed.hour_24()?, parsed.minute()?, parsed.second()?);
    let year = match parsed.year() {
        Some(year) => year,
        None => rfc850_year(
            parsed.year_last_two()?,
            month,
            day,
            (hour, minute, second),
            now_s,
        ),
    };
    if year < 1900 {
        return None;
    }
    let date = Date::from_calendar_date(year, month, day).ok()?;
    if date.weekday() != parsed.weekday()? {
        return None;
    }

    let leap_second = second == 60;
    if leap_second && (hour != 23 || minute != 59 || day != month.length(year)) {
        return None;
    }
    // Map a leap second to the first Unix second of the following day.
    let time = Time::from_hms(hour, minute, if leap_second { 59 } else { second }).ok()?;
    Some(UtcDateTime::new(date, time).unix_timestamp() + i64::from(leap_second))
}

fn rfc850_year(last_two: u8, month: Month, day: u8, hms: (u8, u8, u8), now_s: u64) -> i32 {
    let now = UtcDateTime::from_unix_timestamp(i64::try_from(now_s).unwrap_or(i64::MAX))
        .unwrap_or(UtcDateTime::MAX);
    let (this_year, this_month, this_day) = now.to_calendar_date();
    let cutoff_year = this_year + 50;
    let latest_year = cutoff_year.min(9999);
    let year = latest_year - (latest_year - i32::from(last_two)).rem_euclid(100);
    // RFC 850 uses the past century only when the timestamp is more than 50 years ahead.
    if year == cutoff_year && (month, day, hms) > (this_month, this_day, now.as_hms()) {
        year - 100
    } else {
        year
    }
}
