// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings shapes this plugin accepted before the current one. The plugin migrates its own settings (ARC-5):
//! core never knows these shapes. There is no `migrate` method or entry (round 31): [`settle`] is called from `open`
//! and `check` on every load path (boot, reload, admin install), and `open` hands the canonical settings back
//! through `Open::settled`. The plugin holds no data of its own, so it has no data marker to refuse as newer.
//!
//! The shapes handled:
//! - `jwks_min_refetch_secs` (1.5.5's bound on the plugin's own kid-rotation refetch) is dropped, with one report
//!   line: core rate-limits the refetch of an unknown key now (`auth.unknown_key_refresh_s`), so the setting has
//!   no reader left, and it maps to no core setting of its own (core's is global, this was per instance);
//! - a key that is `null` is the same as absent and is dropped.
//!
//! Settings that are already canonical are one parse and no write: `canonical` is `None`.

use busbar_plugin_abi::fail::Fail;
use sonic_rs::Value;

use crate::config::{config_refusal, Config};

/// Settings brought to the current shape.
#[derive(Debug)]
pub(crate) struct Settled {
    /// The settings, read.
    pub config: Config,
    /// One report line per conversion step taken (never a value).
    pub notes: Vec<String>,
    /// The canonical settings JSON when the document was converted; `None` when it already was canonical.
    pub canonical: Option<String>,
}

/// `bag` in any shape this plugin has taken, as the current one.
///
/// # Errors
/// `R_CONFIG`, naming the key and never echoing a value, for settings in no known shape.
pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let value: Value =
        sonic_rs::from_slice(bag).map_err(|_| config_refusal("settings: must be a JSON object"))?;
    let (config, report) = Config::read(&value)?;
    let canonical = report.changed.then(|| config.canonical());
    Ok(Settled {
        config,
        notes: report.notes,
        canonical,
    })
}
