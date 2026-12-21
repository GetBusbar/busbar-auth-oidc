// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Canonicalizes older settings shapes during `check` and `open` (drops retired keys and null optionals).

use busbar_plugin_sdk::fail::Fail;
use sonic_rs::Value;

use crate::config::{config_refusal, Config};

#[derive(Debug)]
pub(crate) struct Settled {
    pub config: Config,
    pub notes: Vec<String>,
    pub canonical: Option<String>,
}

pub(crate) fn settle(bag: &[u8]) -> Result<Settled, Fail> {
    let value: Value =
        sonic_rs::from_slice(bag).map_err(|_| config_refusal("settings: must be a JSON object"))?;
    let (config, notes) = Config::read(&value)?;
    let canonical = (!notes.is_empty()).then(|| config.canonical());
    Ok(Settled {
        config,
        notes,
        canonical,
    })
}
