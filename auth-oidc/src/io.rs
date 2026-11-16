// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the plugin asks of the host: the clock, a signature check, a secret by handle and one FETCH. The
//! production [`HostIo`] maps each onto the one host service or Need step it is (IF §5.1, §6.3); the unit tests
//! drive the same verify, discovery and login code through a scripted double, so the provider-facing behaviour is
//! tested without an ABI host. There is no `random` and no `digest` here: core mints the PKCE pair, the state and
//! the nonce (round 22), so this plugin cannot draw or hash one of its own.

use core::future::Future;

use busbar_plugin_abi::host::{CryptoErr, Host, HostExt, Key, Sig};
use busbar_plugin_abi::need::need::{self, Fetch, NeedErr};
use busbar_plugin_abi::need::{SecretHandle, TrustHandle};
use zeroize::Zeroizing;

/// The host's signature check, the one thing the synchronous `verify` needs of it.
pub(crate) trait Crypto {
    /// `Ok(true)` for a valid signature, `Ok(false)` for an invalid one (`Host::verify`).
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr>;
}

impl Crypto for Host {
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        self.verify(alg, key, message, signature)
    }
}

/// One request this plugin sends: discovery and the JWKS (GET), or the login's token exchange (POST).
pub(crate) struct Call<'a> {
    pub method: &'static str,
    pub url: &'a str,
    pub headers: &'a [(&'a str, &'a [u8])],
    pub body: &'a [u8],
    pub max_body: u64,
    /// The operator CA (`TrustHandle(0)` = the policy roots only).
    pub trust: TrustHandle,
    /// The stated egress class (`need::egress::*`).
    pub egress: u32,
}

/// The provider's answer, as the FETCH returned it.
pub(crate) struct Answer {
    pub status: u16,
    /// Header names are lowercase (the host's).
    pub headers: Vec<(String, Vec<u8>)>,
    /// Zeroized on drop: a token endpoint's body holds the id, access and refresh tokens.
    pub body: Zeroizing<Vec<u8>>,
}

impl Answer {
    /// The first value of header `name` (lowercase).
    pub(crate) fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

/// The host as discovery, the key refresh and the login see it.
pub(crate) trait Io: Crypto + Sync {
    /// Wall-clock seconds.
    fn now_s(&self) -> u64;
    /// The value behind a secret handle (the SECRET Need).
    fn secret(
        &self,
        handle: SecretHandle,
    ) -> impl Future<Output = Result<Zeroizing<Vec<u8>>, NeedErr>> + Send;
    /// One request (the FETCH Need).
    fn call(&self, call: &Call<'_>) -> impl Future<Output = Result<Answer, NeedErr>> + Send;
    /// One log line (`Host::log_error`; `error` is a declared error number, 0 = none).
    fn log(&self, level: u32, error: u16, msg: &str);
}

/// The production host.
pub(crate) struct HostIo {
    host: &'static Host,
}

impl HostIo {
    pub(crate) fn new(host: &'static Host) -> Self {
        HostIo { host }
    }
}

impl Crypto for HostIo {
    fn check_signature(
        &self,
        alg: Sig,
        key: Key<'_>,
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, CryptoErr> {
        self.host.verify(alg, key, message, signature)
    }
}

impl Io for HostIo {
    fn now_s(&self) -> u64 {
        self.host.now_s()
    }

    async fn secret(&self, handle: SecretHandle) -> Result<Zeroizing<Vec<u8>>, NeedErr> {
        need::secret(handle).await
    }

    fn log(&self, level: u32, error: u16, msg: &str) {
        self.host.log_error(level, error, msg);
    }

    async fn call(&self, call: &Call<'_>) -> Result<Answer, NeedErr> {
        let fetch = Fetch {
            method: call.method,
            url: call.url,
            headers: call.headers,
            body: call.body,
            max_body: call.max_body,
            trust: call.trust,
            cert: None,
            egress: call.egress,
        };
        let fetched = need::fetch(&fetch).await?;
        Ok(Answer {
            status: fetched.status,
            headers: fetched.headers,
            body: Zeroizing::new(fetched.body),
        })
    }
}
