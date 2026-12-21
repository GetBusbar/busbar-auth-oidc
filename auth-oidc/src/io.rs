// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Host service traits (`Crypto` and `Io`) abstracting clock, crypto, secrets, and HTTP fetch
//! over [`HostIo`] in production and a scripted double in unit tests.

use core::future::Future;

use busbar_plugin_sdk::host::{CryptoErr, Digest, Hash, HostExt, Key, Sig};
use busbar_plugin_sdk::need::SecretHandle;
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::{Ctx, NeedErr};

pub(crate) trait Crypto {
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr>;
}

pub(crate) use busbar_plugin_sdk::typed::{Fetch as Call, Fetched as Answer};

pub(crate) trait Io: Crypto + Sync {
    fn now_s(&self) -> u64;
    fn random_into(&self, buf: &mut [u8]) -> Result<(), CryptoErr>;
    fn digest(&self, hash: Hash, data: &[u8]) -> Result<SecureVec, CryptoErr>;
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<SecureVec, NeedErr>> + Send;
    fn call(&self, call: &Call<'_>) -> impl Future<Output = Result<Answer, NeedErr>> + Send;
    fn log(&self, level: u32, error: u16, msg: &str);
}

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
