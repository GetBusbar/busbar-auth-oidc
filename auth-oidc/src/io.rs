// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plugin asks of the host: the clock, a signature check, random bytes, a digest, a secret by handle and
//! one FETCH. The production [`HostIo`] maps each onto the one host service or `Ctx::need` it is (IF §5.1, §6.3);
//! the unit tests drive the same verify, discovery and login code through a scripted double, so the
//! provider-facing behaviour is tested without an ABI host. Core mints the state key and the nonce; the login's
//! PKCE pair is this plugin's own (E01 phase 2), drawn with the host's `random` and hashed with its `digest`, so
//! the plugin holds no generator and no hash of its own.

use core::future::Future;

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt, Key, Sig};
use busbar_plugin_sdk::need::SecretHandle;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::{Ctx, NeedErr};

/// The host's signature check, the one thing the synchronous `verify` needs of it.
pub(crate) trait Crypto {
    /// `Ok(true)` for a valid signature, `Ok(false)` for an invalid one (`HostExt::verify`).
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr>;
}

// One request this plugin sends (discovery and the JWKS, GET; the login's token exchange, POST) and the provider's
// answer: the FETCH Need's own shapes. The answer's header names are lowercase (the host's) and its body is
// zeroized on drop: a token endpoint's body holds the id, access and refresh tokens.
pub(crate) use busbar_plugin_sdk::typed::{Fetch as Call, Fetched as Answer};

/// The host as discovery, the key refresh and the login see it.
pub(crate) trait Io: Crypto + Sync {
    /// Wall-clock seconds.
    fn now_s(&self) -> u64;
    /// Fill `buf` from the host's DRBG (`HostExt::random_into`). An error is the module failing, never zero bytes.
    fn random_into(&self, buf: &mut [u8]) -> Result<(), CryptoErr>;
    /// The `hash` digest of `data` (`HostExt::digest_into`), in a wiped holder.
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec, CryptoErr>;
    /// The value behind a secret handle (the SECRET Need).
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send;
    /// One request (the FETCH Need).
    fn call(&self, call: &Call<'_>) -> impl Future<Output = Result<Answer, NeedErr>> + Send;
    /// One log line (`HostExt::log_error`; `error` is a declared error number, 0 = none).
    fn log(&self, level: u32, error: u16, msg: &str);
}

/// The production host: the call's context.
pub(crate) struct HostIo<'a>(pub Ctx<'a>);

impl Crypto for HostIo<'_> {
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        self.0.services().verify(alg, key, message, signature)
    }
}

impl Io for HostIo<'_> {
    fn now_s(&self) -> u64 {
        self.0.services().now_s()
    }

    fn random_into(&self, buf: &mut [u8]) -> Result<(), CryptoErr> {
        self.0.services().random_into(buf)
    }

    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec, CryptoErr> {
        // DIGEST-INTO: the host writes the digest in place; only the wiped holder leaves this frame.
        let mut d = Digest::empty();
        self.0.services().digest_into(hash, data, &mut d)?;
        Ok(SecureVec::from(d.as_slice()))
    }

    async fn secret(&self, handle: SecretHandle) -> Result<SecureVec, NeedErr> {
        self.0.need(handle).await
    }

    fn log(&self, level: u32, error: u16, msg: &str) {
        self.0.services().log_error(level, error, msg);
    }

    async fn call(&self, call: &Call<'_>) -> Result<Answer, NeedErr> {
        self.0.need(call).await
    }
}
