// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `e2e.rs`'s support: the shared host double (`shared.rs`), plus the on-disk cdylib arm and an
//! issuer that also serves its JWKS over a certificate-verified loopback HTTPS endpoint.

use std::io::Write as _;
use std::ops::Deref;
use std::sync::Arc;

use busbar_plugin_loader::dispatch::kinds::auth::Auth;
use busbar_plugin_loader::dispatch::load_dropped;

#[path = "shared.rs"]
mod shared;
pub use shared::*;

/// Which door.
pub enum Arm<'a> {
    /// The cdylib on disk, admitted against the Statement it renders.
    File(&'a std::path::Path),
}

/// `arm` bound to `idp`.
pub fn bind(arm: &Arm<'_>, idp: &Arc<Idp>) -> Door {
    let Arm::File(path) = arm;
    let (dispatcher, plugin) = bind_with::<Auth>(idp, |bind| {
        let stated = busbar_plugin_loader::dispatch::rendering_of_library(path)
            .expect("the cdylib opens")
            .expect("the cdylib exports the door");
        load_dropped::<Auth>(path, &stated, bind)
    });
    Door {
        dispatcher,
        plugin: plugin.expect("the door loads"),
    }
}

/// One whole HTTP request off `stream`: the head, then as many body bytes as it states.
fn read_request(stream: &mut impl std::io::Read) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = stream.read(&mut chunk) {
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        let text = String::from_utf8_lossy(&buf);
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text[..end]
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            if buf.len() >= end + 4 + length {
                break;
            }
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

/// A running local issuer: its signing key, and where its JWKS is served.
pub struct Issuer {
    key: shared::Issuer,
    jwks_url: String,
    cert_pem: String,
}

impl Issuer {
    /// Start an issuer signing under key id `kid`.
    pub fn start(kid: &str) -> Issuer {
        let key = shared::Issuer::start(kid);
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()])
            .expect("mint a self-signed certificate");
        let cert_pem = cert.cert.pem();
        let chain = vec![cert.cert.der().clone()];
        let private = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()),
        );
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(chain, private)
            .expect("server certificate"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a loopback port");
        let jwks_url = format!(
            "https://{}/jwks",
            listener.local_addr().expect("local addr")
        );
        let served = key.jwks().to_owned();
        std::thread::spawn(move || {
            for socket in listener.incoming() {
                let (Ok(socket), Ok(session)) =
                    (socket, rustls::ServerConnection::new(config.clone()))
                else {
                    continue;
                };
                let mut stream = rustls::StreamOwned::new(session, socket);
                let _ = read_request(&mut stream);
                let (status, body) = (200, &served);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.flush();
            }
        });
        Issuer {
            key,
            jwks_url,
            cert_pem,
        }
    }

    /// Where the JWKS is served (`https://127.0.0.1:<port>/jwks`).
    pub fn jwks_url(&self) -> &str {
        &self.jwks_url
    }

    /// The PEM certificate the JWKS endpoint presents — the module's `ca_cert_pem`.
    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }
}

/// The issuer's key: its JWKS document and the tokens it signs.
impl Deref for Issuer {
    type Target = shared::Issuer;

    fn deref(&self) -> &shared::Issuer {
        &self.key
    }
}
