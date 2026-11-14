// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **OIDC auth module as a droppable busbar plugin**: the logic crate re-exported whole, and its
//! door (`busbar_auth_oidc::door`, the auth kind's memory ABI) exported as this image's one
//! symbol, `busbar_plugin_door` (`export_door!`). Build it, drop the packed tarball into the
//! engine's plugins folder, define it once under `identity-providers:` (`module: oidc` plus its
//! `settings:`) and reference that name from `auth.chain`. The logic crate is
//! `#![forbid(unsafe_code)]` and exports nothing, so a build that links it carries no door symbol.

#![forbid(unsafe_code)]

pub use busbar_auth_oidc::{door, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
#[expect(
    unsafe_code,
    reason = "the export macro emits the one no_mangle symbol"
)]
mod exported {
    busbar_contract::export_door!(busbar_auth_oidc::door);
}
