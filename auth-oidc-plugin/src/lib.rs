// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The dropped-in build of busbar-auth-oidc: the one exported symbol, `busbar_plugin`, over the same `PLUGIN`
//! header the linked build registers (compiled-in = dropped-in, IF §7.7). `export!` is the only `#[no_mangle]`
//! site; this crate holds no other code.

busbar_plugin_abi::export!(busbar_auth_oidc::PLUGIN);
