// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Dynamic-load wrapper for `busbar-auth-oidc`: exports `busbar_plugin` only under `dropped-in`.
#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_auth_oidc::PLUGIN);
