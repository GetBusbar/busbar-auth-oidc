// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The dropped-in build of busbar-auth-oidc: the one exported symbol, `busbar_plugin`, over the same `PLUGIN`
//! header the linked build registers (compiled-in = dropped-in, IF §7.7). `export!` is the only `#[no_mangle]`
//! site, and only under the `dropped-in` feature, so a build that links this crate carries no symbol; this crate
//! holds no other code.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_oidc::PLUGIN);
