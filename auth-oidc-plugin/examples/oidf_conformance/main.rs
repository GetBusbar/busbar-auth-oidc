// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `fapi2` CONFORMANCE SUITE (`testing/conformance/suites.tsv`): the OpenID Foundation
//! conformance suite, `fapi2-security-profile-final-test-plan` (OP), judging core's OAuth 2.0 /
//! FAPI 2.0 authorization server with this repository's OIDC module verifying its tokens on the
//! protected resource ("tests engine OAuth2/FAPI2 authorization server via auth-oidc",
//! docs/CONFORMANCE-PLACEMENT.md in busbar-release). It is the Rust port of the deleted
//! `busbar/testing/oidf-conformance/oidf.py` rig. It writes `$CONFORMANCE_OUT/verdict.json` and
//! `$CONFORMANCE_OUT/report.json` (busbar.conformance.report/1); the counts are the suite's own.
//!
//! THE INSTRUMENT, upstream's and unmodified, at release-v5.3.3 ([`SUITE_COMMIT`]):
//!   * the server: `/server/fapi-test-suite.jar` from the release image
//!     (registry.gitlab.com/openid/conformance-suite, index [`SERVER_INDEX`]), taken from its layer
//!     blob by digest, and run on the JDK of the same image (its JDK layer, by digest);
//!   * MongoDB 6.0.13 (the version the suite's own compose file names), the official archive by
//!     the sha256 MongoDB publishes;
//!   * the runner: the release's own `scripts/run-test-plan.py` (+ `conformance.py`,
//!     `test_plan_parser.py`, `certs-keys/`), fetched by commit id, on the gate's pinned Python
//!     (`CONFORMANCE_PYTHON`) with its dependency closure (httpx, pyparsing) as wheels by sha256.
//!
//! Everything is fetched by digest at run time ([`stage`]); a mismatch fails closed. When the
//! busbar-release instruments row for `fapi2` provides `/opt/busbar-conformance/oidf`, that bundle
//! is used instead (same layout). The suite's nginx front is not used: the server terminates TLS
//! itself with the run's throwaway leaf (the plan uses DPoP, not mTLS, so the front's mTLS
//! listener has nothing to carry).
//!
//! THE PLAN: `[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop]
//! [fapi_profile=plain_fapi]`, every module, as the runner lists it. `oidf-oauth2` in the registry
//! is the same run (the suite has no plain OAuth2 server plan).
//!
//! THE SUBJECT: `BUSBAR_CONFORMANCE_SUBJECT` (engine-green's test-harness core on an MR or dev)
//! with `BUSBAR_CONFORMANCE_SUBJECT_PLUGIN` (this repository's pack, module `oidc`) dropped in,
//! beside the companions of `testing/conformance/plugins` ([`COMPANIONS`]): the `file` secret
//! source, the SQLite store, the HTTP transport and busbar-plane-decisions, whose model listing is
//! the protected resource (core issues only for a plane route's audience, CC-53). Booted with `issuer: {fapi2: true}` on a TLS data
//! listener whose `public_url` is the issuer. The resource's auth chain is `[keys, oidc]`; the OIDC
//! module trusts the issuer's ES256 key through a loopback JWKS (a node's connector refuses its own
//! ports).
//!
//! THE RESOURCE OWNER: core's consent page is on the admin listener. The suite's in-JVM browser
//! cannot present an admin bearer, so the rig-only `oidf_operator` module (examples/oidf_operator.rs,
//! built and packed unsigned here, never shipped) is the admin chain: it admits only loopback
//! requests to `/oauth/consent`. The browser then presses Approve (Deny for
//! `user-rejects-authentication`) exactly as the old rig's browser did.
//!
//! THE VERDICT: each listed module needs one FINISHED/PASSED result from this run's export.
//! Only the documented refusal can turn a REVIEW into a pass. The suite's export stays in a
//! fresh `export-*` directory beside the runner and process logs in `$CONFORMANCE_OUT`.

#![allow(
    clippy::needless_borrows_for_generic_args,
    reason = "a rig driver: paths are passed by reference to Command builders throughout"
)]

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use serde_json::{json, Value};

mod subject_digest;
#[cfg(test)]
mod tests;

type Res<T> = Result<T, String>;

// ---------------------------------------------------------------------------------------------
// PINS
// ---------------------------------------------------------------------------------------------

const SUITE_REPO: &str = "https://gitlab.com/openid/conformance-suite.git";
const SUITE_TAG: &str = "release-v5.3.3";
const SUITE_COMMIT: &str = "7d420f716e49d44f8a6b04f0a3e240ad6d68ab55";
/// The release image's index (amd64 and arm64 manifests); the blobs below are its layers.
const SERVER_INDEX: &str =
    "sha256:377ab51f011d821c4b6f7729053e85adf062d691e51a3615f40507fd900a2436";
const REGISTRY: &str = "https://registry.gitlab.com/v2/openid/conformance-suite/blobs/";
const REGISTRY_TOKEN: &str =
    "https://gitlab.com/jwt/auth?service=container_registry&scope=repository:openid/conformance-suite:pull";
/// `COPY target/fapi-test-suite.jar /server/`: the same layer in both architectures' manifests.
const JAR_LAYER: &str = "eb374031072c24da2f6606d221f608609f60ef75e7fe566beeab9272730894e6";
/// The image's JDK (Temurin jdk-21.0.12.1+1 at /opt/java/openjdk), per architecture.
const JDK_LAYER_AARCH64: &str = "c8537097331f4921359f6968475d40ea5623d60da4a2dc36f7c2d49c19360cf2";
const JDK_LAYER_X86_64: &str = "4411437139e9ca69460255dfb3dfc7a92fdb38dc8aa6f93dc99ab7380e7b5781";
/// MongoDB 6.0.13 (the suite's compose file names mongo:6.0.13), MongoDB's published sha256.
const MONGO_VERSION: &str = "6.0.13";
const MONGO_AARCH64: &str = "52c1ba56942ebeaf9fec7bab9be2fbeb02177fe8ae43ea06a34c1839c0392410";
const MONGO_X86_64: &str = "1d5bedefdaa86a473c153ee8ee04e0b9c21a6c8ecb49081907684ba290aca4df";
/// The runner's dependencies (scripts/requirements.txt: httpx, pyparsing), the closure, by PyPI sha256.
const WHEELS: &[(&str, &str)] = &[
    ("https://files.pythonhosted.org/packages/12/b8/4bd346e22b28902df4d651910f5242c28d84e4a5c2435ca5c3f797ed7e2e/anyio-4.15.1-py3-none-any.whl",
     "6152fdbbf9a77fdec97731721bebf7c4c44f7c29b424b0065826173efc7ed101"),
    ("https://files.pythonhosted.org/packages/32/d1/a3652fe2c19134d0d15922177821d863cbd7e842d53a21bbe7e8e3a1b5ac/certifi-2026.10.23-py3-none-any.whl",
     "e9b54de76e530bb6cf0ccd036787103acb58fd42ba930ea8bf948ddbaa2f61d1"),
    ("https://files.pythonhosted.org/packages/04/4b/29cac41a4d98d144bf5f6d33995617b185d14b22401f75ca86f384e87ff1/h11-0.16.0-py3-none-any.whl",
     "63cf8bbe7522de3bf65932fda1d9c2772064ffb3dae62d55932da54b31cb6c86"),
    ("https://files.pythonhosted.org/packages/7e/f5/f66802a942d491edb555dd61e3a9961140fd64c90bce1eafd741609d334d/httpcore-1.0.9-py3-none-any.whl",
     "2d400746a40668fc9dec9810239072b40b4484b640a8c38fd654a024c7a1bf55"),
    ("https://files.pythonhosted.org/packages/2a/39/e50c7c3a983047577ee07d2a9e53faf5a69493943ec3f6a384bdc792deb2/httpx-0.28.1-py3-none-any.whl",
     "d909fcccc110f8c7faf814ca82a9a4d816bc5a6dbfea25d6591d6985b8ba59ad"),
    ("https://files.pythonhosted.org/packages/58/a2/bb081bab032533a855d44de1d56f8e8426114ff1ba5d1f07a438a0a654f8/idna-3.20-py3-none-any.whl",
     "ab7ae7122974553370f0bdb919e1a960b2cd1bc1ef0276416d896db81c14582c"),
    ("https://files.pythonhosted.org/packages/38/bb/d215ee7c73b61497b28a5503f9f53523f294fcc936762b7caf90e0c1c2b5/pyparsing-3.3.3-py3-none-any.whl",
     "ece8c00a69cf01b45d0b1dedabb469c90d8caf996d4fda40f147627a122849a4"),
    ("https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl",
     "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8"),
];
/// A bundle the busbar-release instruments row provides, used in place of the run-time fetch.
const BUNDLE: &str = "/opt/busbar-conformance/oidf";

// ---------------------------------------------------------------------------------------------
// THE PLAN
// ---------------------------------------------------------------------------------------------

const PLAN: &str = "fapi2-security-profile-final-test-plan[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_profile=plain_fapi]";
const STANDARD: &str = "OpenID Foundation conformance suite: FAPI 2.0 Security Profile Final (tests engine OAuth2/FAPI2 authorization server via auth-oidc)";
const ALIAS: &str = "busbar-oidf";
const SCOPE: &str = "conformance";
const AS_KID: &str = "busbar-oidf-as";
const PLAN_BUDGET: Duration = Duration::from_secs(3 * 3600);
/// The protected resource the suite calls: the decisions plane's own model listing (its route 5),
/// answered by the plane with no upstream.
const RESOURCE_PATH: &str = "/busbar/decisions/v1/models";
const RESOURCE_ROUTE: &str = "5";
/// The one decisions model the token roles are granted, so the listing (the resource) reaches a
/// member: core answers a caller whose grant reaches none 403 insufficient_scope. Its provider is a
/// jev entry the listing never dials.
const RESOURCE_MODEL: &str = "oidf-resource";
/// The other plugins the subject loads (`testing/conformance/plugins`, each harness-signed by the gate):
/// the `file` secret source, the SQLite store, the HTTP transport (core links none of them) and the
/// plane whose route is the protected resource.
const COMPANIONS: [&str; 4] = [
    "busbar-secret-file",
    "busbar-store-sqlite",
    "busbar-transport-http",
    "busbar-plane-decisions",
];

const REPORT_SCHEMA: &str = "busbar.conformance.report/1";

// ---------------------------------------------------------------------------------------------
// PROCESSES
// ---------------------------------------------------------------------------------------------

/// A child process, killed and reaped when it drops.
struct Proc {
    child: Child,
    what: String,
    log: PathBuf,
}

impl Proc {
    fn spawn<const N: usize>(
        mut cmd: Command,
        what: &str,
        log: PathBuf,
        ports: [TcpListener; N],
    ) -> Res<Self> {
        let out = fs::File::create(&log)
            .map_err(|e| format!("{what}: no log at {}: {e}", log.display()))?;
        let err = out.try_clone().map_err(|e| format!("{what}: {e}"))?;
        cmd.stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::from(err));
        drop(ports);
        let child = cmd
            .spawn()
            .map_err(|e| format!("{what} did not start: {e}"))?;
        Ok(Self {
            child,
            what: what.to_owned(),
            log,
        })
    }

    fn alive(&mut self) -> Res<()> {
        match self.child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(status)) => Err(format!(
                "{} exited ({status}): {}",
                self.what,
                tail(&self.log)
            )),
            Err(e) => Err(format!("{} could not be polled: {e}", self.what)),
        }
    }
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Read at most the last 4000 bytes, tolerating partial or invalid UTF-8.
fn tail(log: &Path) -> String {
    fn suffix(log: &Path) -> std::io::Result<String> {
        const LIMIT: u64 = 4000;
        let mut file = fs::File::open(log)?;
        let start = file.metadata()?.len().saturating_sub(LIMIT);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        file.take(LIMIT).read_to_end(&mut bytes)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
    suffix(log).unwrap_or_default()
}

/// Poll `ready` until it holds, `proc` still running, for at most `secs`.
fn wait_until(what: &str, secs: u64, proc: &mut Proc, mut ready: impl FnMut() -> bool) -> Res<()> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        proc.alive()?;
        if ready() {
            return proc.alive();
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{what} did not happen within {secs}s: {}",
                tail(&proc.log)
            ));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Run `cmd` to completion, its output appended to `log`; a non-zero exit is an error naming `what`.
fn run(cmd: &mut Command, what: &str, log: &Path) -> Res<()> {
    let out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .map_err(|e| format!("{what}: no log at {}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| format!("{what}: {e}"))?;
    let status = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .status()
        .map_err(|e| format!("{what} did not start: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{what} exited {status}: {}", tail(log)))
    }
}

/// `cmd`'s stdout, when it exits 0.
fn capture(cmd: &mut Command, what: &str) -> Res<String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{what} did not start: {e}"))?;
    if out.status.success() {
        String::from_utf8(out.stdout).map_err(|_| format!("{what}: output is not UTF-8"))
    } else {
        Err(format!(
            "{what} exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(2000)
                .collect::<String>()
        ))
    }
}

fn reserve_port() -> Res<(TcpListener, u16)> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("no free port: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("no free port: {e}"))?;
    Ok((listener, addr.port()))
}

/// These children need their URLs before startup and bind their own sockets. Retry the
/// narrow handoff race with fresh reservations, rebuilding every URL for the new ports.
fn retry_bind<T>(mut start: impl FnMut() -> Res<T>) -> Res<T> {
    for _ in 0..2 {
        match start() {
            Err(e) if address_in_use(&e) => say("port already in use, retrying startup"),
            result => return result,
        }
    }
    start()
}

fn address_in_use(error: &str) -> bool {
    let text = error.to_ascii_lowercase();
    text.contains("address already in use")
        || text.contains("addrinuse")
        || (text.contains("port ") && text.contains("already in use"))
}

fn write(path: &Path, bytes: impl AsRef<[u8]>) -> Res<()> {
    fs::write(path, bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// Publish only a complete document. Keep the staging file on the destination filesystem.
fn publish(path: &Path, text: &str) -> Res<()> {
    let temp = path.with_extension(unique_name("tmp"));
    let error = |e| format!("{}: {e}", path.display());
    let mut file = fs::File::create_new(&temp).map_err(error)?;
    let result = file
        .write_all(text.as_bytes())
        .and_then(|()| file.sync_all());
    drop(file);
    result.and_then(|()| fs::rename(&temp, path)).map_err(|e| {
        let _ = fs::remove_file(&temp);
        error(e)
    })
}

fn mkdir(path: &Path) -> Res<()> {
    fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn say(text: &str) {
    println!("oidf: {text}");
    let _ = std::io::stdout().flush();
}

/// The environment a child process is given: these variables as the job has them, and nothing else
/// (no CI_* variable, no job token). The engine loading the unsigned rig operator additionally gets
/// only the harness's first-party key ([`boot_subject`]).
const CHILD_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "RUSTUP_TOOLCHAIN",
    "CARGO_NET_OFFLINE",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_INCREMENTAL",
    "CC",
    "CXX",
    "AR",
];

/// The proxy variables, given only to the instrument fetchers ([`fetcher`]): every other child talks to
/// loopback alone and gets none, so loopback traffic never meets a proxy.
const PROXY_ENV: &[&str] = &["http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"];

/// This run's private temporary directory (inside the work dir), the children's `TMPDIR`.
static CHILD_TMP: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Every child process is built here: a cleared environment, then [`CHILD_ENV`] and `TMPDIR`.
fn child(program: impl AsRef<std::ffi::OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear();
    for name in CHILD_ENV {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    if let Some(tmp) = CHILD_TMP.get() {
        cmd.env("TMPDIR", tmp);
    }
    cmd
}

/// A [`child`] that fetches the instrument from outside (the registry, the archives, the runner's git):
/// it also gets [`PROXY_ENV`].
fn fetcher(program: &str) -> Command {
    let mut cmd = child(program);
    for name in PROXY_ENV {
        if let Some(value) = std::env::var_os(name) {
            cmd.env(name, value);
        }
    }
    cmd
}

fn unique_name(prefix: &str) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{prefix}-{}-{nanos}", std::process::id())
}

/// Never reuse a previous run's directory, even if the generated name collides.
fn fresh_dir(path: &Path) -> Res<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The run's private keys and subject config live under the project dir, else beside `out`.
fn work_dir(out: &Path) -> Res<PathBuf> {
    let base = std::env::var_os("CI_PROJECT_DIR")
        .map(PathBuf::from)
        .or_else(|| out.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| out.to_path_buf());
    let work = std::path::absolute(base)
        .map_err(|e| format!("CI_PROJECT_DIR: {e}"))?
        .join(unique_name(".oidf-work"));
    fresh_dir(&work)?;
    let tmp = work.join("tmp");
    mkdir(&tmp)?;
    let _ = CHILD_TMP.set(tmp);
    Ok(work)
}

// ---------------------------------------------------------------------------------------------
// DIGESTS AND FETCHES
// ---------------------------------------------------------------------------------------------

/// The sha256 of `path`, by the runner's `sha256sum`.
fn sha256_file(path: &Path) -> Res<String> {
    let text = capture(child("sha256sum").arg(path), "sha256sum")?;
    let digest = text.split_whitespace().next().unwrap_or("").to_owned();
    if digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(digest)
    } else {
        Err(format!(
            "sha256sum printed no digest for {}",
            path.display()
        ))
    }
}

/// `url` into `dest`, held to `sha256` (an existing file that already matches is kept).
fn fetch(url: &str, dest: &Path, sha256: &str, bearer: Option<&str>, log: &Path) -> Res<()> {
    if dest.is_file() && sha256_file(dest)? == sha256 {
        return Ok(());
    }
    let mut cmd = fetcher("curl");
    cmd.args([
        "-fsSL",
        "--retry",
        "3",
        "--retry-delay",
        "2",
        "--max-time",
        "900",
        "-o",
    ])
    .arg(dest);
    if let Some(token) = bearer {
        cmd.arg("-H").arg(format!("Authorization: Bearer {token}"));
    }
    cmd.arg(url);
    run(&mut cmd, &format!("fetching {url}"), log)?;
    let got = sha256_file(dest)?;
    if got == sha256 {
        Ok(())
    } else {
        Err(format!("{url}: sha256 {got}, pinned {sha256}"))
    }
}

/// An anonymous pull token for the suite's public image repository.
fn registry_token() -> Res<String> {
    let text = capture(
        fetcher("curl").args(["-fsSL", "--max-time", "60", REGISTRY_TOKEN]),
        "the registry token",
    )?;
    let v: Value =
        serde_json::from_str(&text).map_err(|e| format!("the registry token answer: {e}"))?;
    v.get("token")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "the registry gave no pull token".to_owned())
}

// ---------------------------------------------------------------------------------------------
// THE INSTRUMENT
// ---------------------------------------------------------------------------------------------

struct Instrument {
    jar: PathBuf,
    java_home: PathBuf,
    mongod: PathBuf,
    /// The release's `scripts/` directory.
    scripts: PathBuf,
    /// The runner's dependency closure, unpacked (its PYTHONPATH).
    deps: PathBuf,
    python: PathBuf,
}

/// The instrument: the release-row bundle when the runner has one, else fetched by digest into `dir`.
fn stage(dir: &Path, log: &Path) -> Res<Instrument> {
    let python = std::env::var_os("CONFORMANCE_PYTHON")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .ok_or_else(|| {
            "CONFORMANCE_PYTHON is unset: the gate provides the pinned Python".to_owned()
        })?;
    let python = std::path::absolute(python).map_err(|e| format!("CONFORMANCE_PYTHON: {e}"))?;
    let (jdk_layer, mongo_sum, mongo_arch) = match std::env::consts::ARCH {
        "aarch64" => (JDK_LAYER_AARCH64, MONGO_AARCH64, "aarch64"),
        "x86_64" => (JDK_LAYER_X86_64, MONGO_X86_64, "x86_64"),
        other => return Err(format!("no instrument pin for {other}")),
    };
    let bundle = PathBuf::from(BUNDLE);
    let root = if bundle.join("revision").is_file() {
        let stated = fs::read_to_string(bundle.join("revision")).unwrap_or_default();
        if stated.trim() != SUITE_COMMIT {
            return Err(format!(
                "{BUNDLE} provides the suite at {}, this rig pins {SUITE_COMMIT}",
                stated.trim()
            ));
        }
        say(&format!("instrument: the provided bundle {BUNDLE}"));
        bundle
    } else {
        say("instrument: fetching the pinned instrument by digest");
        let dl = dir.join("dl");
        mkdir(&dl)?;
        let token = registry_token()?;
        let jar_blob = dl.join("jar-layer.tar");
        fetch(
            &format!("{REGISTRY}sha256:{JAR_LAYER}"),
            &jar_blob,
            JAR_LAYER,
            Some(&token),
            log,
        )?;
        let jdk_blob = dl.join("jdk-layer.tar");
        fetch(
            &format!("{REGISTRY}sha256:{jdk_layer}"),
            &jdk_blob,
            jdk_layer,
            Some(&token),
            log,
        )?;
        let mongo_name = format!("mongodb-linux-{mongo_arch}-ubuntu2204-{MONGO_VERSION}");
        let mongo_tgz = dl.join(format!("{mongo_name}.tgz"));
        fetch(
            &format!("https://fastdl.mongodb.org/linux/{mongo_name}.tgz"),
            &mongo_tgz,
            mongo_sum,
            None,
            log,
        )?;
        let root = dir.join("bundle");
        for sub in ["server", "jdk", "mongo", "wheels"] {
            mkdir(&root.join(sub))?;
        }
        run(
            child("tar")
                .arg("-xf")
                .arg(&jar_blob)
                .arg("-C")
                .arg(root.join("server")),
            "unpacking the server layer",
            log,
        )?;
        run(
            child("tar")
                .arg("-xf")
                .arg(&jdk_blob)
                .arg("-C")
                .arg(root.join("jdk")),
            "unpacking the JDK layer",
            log,
        )?;
        run(
            child("tar")
                .arg("-xzf")
                .arg(&mongo_tgz)
                .arg("-C")
                .arg(root.join("mongo"))
                .arg("--strip-components")
                .arg("1"),
            "unpacking MongoDB",
            log,
        )?;
        for (url, sum) in WHEELS {
            let name = url.rsplit('/').next().unwrap_or("wheel.whl");
            fetch(url, &root.join("wheels").join(name), sum, None, log)?;
        }
        // The release's runner, by commit id (git checks the object ids): only scripts/ is checked out.
        let src = root.join("src");
        mkdir(&src)?;
        run(
            fetcher("git").arg("-C").arg(&src).args(["init", "-q"]),
            "git init",
            log,
        )?;
        // A named remote, so the partial clone's promisor fetches the blobs scripts/ needs at checkout.
        run(
            fetcher("git")
                .arg("-C")
                .arg(&src)
                .args(["remote", "add", "origin", SUITE_REPO]),
            "git remote add",
            log,
        )?;
        run(
            fetcher("git").arg("-C").arg(&src).args([
                "fetch",
                "-q",
                "--depth",
                "1",
                "--filter=blob:none",
                "origin",
                SUITE_COMMIT,
            ]),
            "fetching the suite's runner",
            log,
        )?;
        run(
            fetcher("git")
                .arg("-C")
                .arg(&src)
                .args(["sparse-checkout", "set", "scripts"]),
            "git sparse-checkout",
            log,
        )?;
        run(
            fetcher("git")
                .arg("-C")
                .arg(&src)
                .args(["checkout", "-q", "FETCH_HEAD"]),
            "git checkout",
            log,
        )?;
        let head = capture(
            fetcher("git")
                .arg("-C")
                .arg(&src)
                .args(["rev-parse", "HEAD"]),
            "git rev-parse",
        )?;
        if head.trim() != SUITE_COMMIT {
            return Err(format!(
                "the suite fetch yielded {}, pinned {SUITE_COMMIT}",
                head.trim()
            ));
        }
        write(&root.join("revision"), format!("{SUITE_COMMIT}\n"))?;
        root
    };
    let deps = dir.join("runner-deps");
    mkdir(&deps)?;
    let wheels = root.join("wheels");
    for (url, sum) in WHEELS {
        let name = url.rsplit('/').next().unwrap_or("wheel.whl");
        let wheel = wheels.join(name);
        if sha256_file(&wheel)? != *sum {
            return Err(format!("runner wheel {name} is not the pinned one"));
        }
        // A wheel is a zip; the pinned Python's own zipfile unpacks it (no pip, no network).
        run(
            child(&python)
                .args(["-I", "-m", "zipfile", "-e"])
                .arg(&wheel)
                .arg(&deps),
            &format!("unpacking {name}"),
            log,
        )?;
    }
    let i = Instrument {
        jar: root.join("server/server/fapi-test-suite.jar"),
        java_home: root.join("jdk/opt/java/openjdk"),
        mongod: root.join("mongo/bin/mongod"),
        scripts: root.join("src/scripts"),
        deps,
        python,
    };
    for needed in [
        i.jar.clone(),
        i.java_home.join("bin/java"),
        i.mongod.clone(),
        i.scripts.join("run-test-plan.py"),
        i.scripts.join("conformance.py"),
        i.scripts.join("test_plan_parser.py"),
        i.scripts.join("certs-keys"),
    ] {
        if !needed.exists() {
            return Err(format!("the OIDF instrument lacks {}", needed.display()));
        }
    }
    Ok(i)
}

// ---------------------------------------------------------------------------------------------
// KEYS (openssl, every one generated for this run and thrown away with it)
// ---------------------------------------------------------------------------------------------

fn openssl(dir: &Path, args: &[&str], log: &Path) -> Res<()> {
    run(
        child("openssl").args(args).current_dir(dir),
        &format!("openssl {}", args.first().unwrap_or(&"")),
        log,
    )
}

/// The run's PKI in `dir`: `ca.pem`, `leaf.pem`/`leaf.key` (DNS:localhost, IP:127.0.0.1),
/// `chain.pem` and `suite.p12` (the suite server's TLS identity).
fn pki(dir: &Path, log: &Path) -> Res<()> {
    write(
        &dir.join("leaf.ext"),
        "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n",
    )?;
    openssl(
        dir,
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
            "-days",
            "3",
            "-subj",
            "/CN=busbar OIDF rig CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        log,
    )?;
    openssl(
        dir,
        &[
            "req",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            "leaf.key",
            "-out",
            "leaf.csr",
            "-subj",
            "/CN=localhost",
        ],
        log,
    )?;
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            "leaf.pem",
            "-days",
            "3",
            "-extfile",
            "leaf.ext",
        ],
        log,
    )?;
    let leaf = fs::read_to_string(dir.join("leaf.pem")).map_err(|e| e.to_string())?;
    let ca = fs::read_to_string(dir.join("ca.pem")).map_err(|e| e.to_string())?;
    write(&dir.join("chain.pem"), format!("{leaf}{ca}"))?;
    openssl(
        dir,
        &[
            "pkcs12",
            "-export",
            "-in",
            "leaf.pem",
            "-inkey",
            "leaf.key",
            "-certfile",
            "ca.pem",
            "-name",
            "suite",
            "-out",
            "suite.p12",
            "-passout",
            "pass:changeit",
        ],
        log,
    )
}

/// The colon-separated hex block after `label` in `openssl ec -text` output.
fn hex_block(text: &str, label: &str) -> Option<Vec<u8>> {
    let mut lines = text.lines().skip_while(|l| l.trim() != label);
    lines.next()?;
    let mut bytes = Vec::new();
    for line in lines {
        let t = line.trim();
        if t.is_empty()
            || !t
                .split(':')
                .all(|h| h.is_empty() || (h.len() == 2 && h.bytes().all(|b| b.is_ascii_hexdigit())))
        {
            break;
        }
        for h in t.split(':').filter(|h| !h.is_empty()) {
            bytes.push(u8::from_str_radix(h, 16).ok()?);
        }
    }
    Some(bytes)
}

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// A P-256 key: its PEM file and its JWK coordinates.
struct EcKey {
    pem: PathBuf,
    x: String,
    y: String,
    d: String,
}

impl EcKey {
    fn generate(dir: &Path, name: &str, log: &Path) -> Res<Self> {
        let file = format!("{name}.pem");
        let pem = dir.join(&file);
        openssl(
            dir,
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-out",
                file.as_str(),
            ],
            log,
        )?;
        let text = capture(
            child("openssl")
                .args(["pkey", "-noout", "-text", "-in"])
                .arg(&pem),
            "openssl pkey -text",
        )?;
        let priv_key = hex_block(&text, "priv:").ok_or("openssl printed no private scalar")?;
        let public = hex_block(&text, "pub:").ok_or("openssl printed no public point")?;
        if public.len() != 65 || public.first() != Some(&4) {
            return Err(format!(
                "{name}: the public point is not an uncompressed P-256 point"
            ));
        }
        let mut d = vec![0_u8; 32];
        let scalar: Vec<u8> = priv_key.iter().copied().skip_while(|b| *b == 0).collect();
        if scalar.len() > 32 {
            return Err(format!(
                "{name}: the private scalar is longer than 32 bytes"
            ));
        }
        d[32 - scalar.len()..].copy_from_slice(&scalar);
        Ok(Self {
            pem,
            x: b64url(&public[1..33]),
            y: b64url(&public[33..65]),
            d: b64url(&d),
        })
    }

    fn public_jwk(&self, kid: &str) -> Value {
        json!({ "kty": "EC", "crv": "P-256", "x": self.x, "y": self.y, "kid": kid, "alg": "ES256", "use": "sig" })
    }

    fn private_jwk(&self, kid: &str) -> Value {
        json!({ "kty": "EC", "crv": "P-256", "x": self.x, "y": self.y, "d": self.d, "kid": kid, "alg": "ES256", "use": "sig" })
    }
}

/// An RSA-2048 key for PS256 (FAPI 2.0's other client-authentication algorithm): its JWK members.
struct RsaKey {
    n: String,
    e: String,
    d: String,
    p: String,
    q: String,
    dp: String,
    dq: String,
    qi: String,
}

impl RsaKey {
    fn generate(dir: &Path, name: &str, log: &Path) -> Res<Self> {
        let file = format!("{name}.pem");
        let pem = dir.join(&file);
        openssl(
            dir,
            &[
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
                "-pkeyopt",
                "rsa_keygen_pubexp:65537",
                "-out",
                file.as_str(),
            ],
            log,
        )?;
        let text = capture(
            child("openssl")
                .args(["pkey", "-noout", "-text", "-in"])
                .arg(&pem),
            "openssl pkey -text",
        )?;
        if !text
            .lines()
            .any(|l| l.trim().starts_with("publicExponent: 65537"))
        {
            return Err(format!("{name}: openssl printed no public exponent 65537"));
        }
        // Big-endian unsigned integers, without the sign byte openssl prints before a high bit.
        let member = |label: &str| -> Res<String> {
            let bytes = hex_block(&text, label)
                .filter(|b| !b.is_empty())
                .ok_or_else(|| format!("{name}: openssl printed no {label}"))?;
            let trimmed: Vec<u8> = bytes.iter().copied().skip_while(|b| *b == 0).collect();
            Ok(b64url(&trimmed))
        };
        Ok(Self {
            n: member("modulus:")?,
            e: b64url(&[1, 0, 1]),
            d: member("privateExponent:")?,
            p: member("prime1:")?,
            q: member("prime2:")?,
            dp: member("exponent1:")?,
            dq: member("exponent2:")?,
            qi: member("coefficient:")?,
        })
    }

    fn public_jwk(&self, kid: &str) -> Value {
        json!({ "kty": "RSA", "n": self.n, "e": self.e, "kid": kid, "alg": "PS256", "use": "sig" })
    }

    fn private_jwk(&self, kid: &str) -> Value {
        json!({
            "kty": "RSA", "n": self.n, "e": self.e, "d": self.d, "p": self.p, "q": self.q,
            "dp": self.dp, "dq": self.dq, "qi": self.qi, "kid": kid, "alg": "PS256", "use": "sig",
        })
    }
}

/// A client's signing key: client 1 signs with PS256 (so the suite runs its RS256-refusal module,
/// which it skips for an ES256 client), client 2 with ES256.
enum ClientKey {
    Rsa(RsaKey),
    Ec(EcKey),
}

impl ClientKey {
    fn public_jwk(&self, kid: &str) -> Value {
        match self {
            Self::Rsa(k) => k.public_jwk(kid),
            Self::Ec(k) => k.public_jwk(kid),
        }
    }

    fn private_jwk(&self, kid: &str) -> Value {
        match self {
            Self::Rsa(k) => k.private_jwk(kid),
            Self::Ec(k) => k.private_jwk(kid),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// THE SUITE: MongoDB and the server, on loopback
// ---------------------------------------------------------------------------------------------

struct Suite {
    base: String,
    _mongo: Proc,
    _server: Proc,
}

fn start_suite(i: &Instrument, work: &Path, pki_dir: &Path, log: &Path) -> Res<Suite> {
    // The suite's in-process browser (HtmlUnit) verifies the subject's TLS: a trust store of the run's
    // CA alone (every party the suite reaches is on loopback under that CA).
    let trust = work.join("java-truststore.p12");
    run(
        child(i.java_home.join("bin/keytool"))
            .args([
                "-importcert",
                "-noprompt",
                "-storepass",
                "changeit",
                "-alias",
                "busbar-oidf-ca",
                "-keystore",
            ])
            .arg(&trust)
            .arg("-file")
            .arg(pki_dir.join("ca.pem")),
        "keytool -importcert",
        log,
    )?;
    let db = work.join("mongodb");
    mkdir(&db)?;
    let (mongo, mongo_port) = retry_bind(|| {
        let (socket, mongo_port) = reserve_port()?;
        let mut mongo_cmd = child(&i.mongod);
        mongo_cmd
            .arg("--dbpath")
            .arg(&db)
            .args([
                "--bind_ip",
                "127.0.0.1",
                "--wiredTigerCacheSizeGB",
                "0.25",
                "--port",
            ])
            .arg(mongo_port.to_string());
        let mut mongo = Proc::spawn(mongo_cmd, "mongod", work.join("mongod.log"), [socket])?;
        wait_until("mongod listening", 120, &mut mongo, || {
            std::net::TcpStream::connect(("127.0.0.1", mongo_port)).is_ok()
        })?;
        Ok((mongo, mongo_port))
    })?;

    let (server, base) = retry_bind(|| {
        let (socket, port) = reserve_port()?;
        let base = format!("https://localhost:{port}");
        let mut java = child(i.java_home.join("bin/java"));
        java.env("JAVA_HOME", &i.java_home)
            .env("SPRING_PROFILES_ACTIVE", "dev")
            .arg("-Xmx640m")
            .arg("-Djava.net.preferIPv4Stack=true")
            .arg(format!("-Djavax.net.ssl.trustStore={}", trust.display()))
            .arg("-Djavax.net.ssl.trustStorePassword=changeit")
            .arg("-Djavax.net.ssl.trustStoreType=PKCS12")
            .arg(format!("-Dfintechlabs.base_url={base}"))
            .arg(format!("-Dfintechlabs.base_mtls_url={base}"))
            .arg(format!(
                "-Dspring.mongodb.uri=mongodb://127.0.0.1:{mongo_port}/test_suite"
            ))
            .arg(format!(
                "-Dspring.data.mongodb.uri=mongodb://127.0.0.1:{mongo_port}/test_suite"
            ))
            .arg("-Dserver.address=127.0.0.1")
            .arg(format!("-Dserver.port={port}"))
            .arg("-Dserver.ssl.enabled=true")
            .arg(format!(
                "-Dserver.ssl.key-store=file:{}",
                pki_dir.join("suite.p12").display()
            ))
            .arg("-Dserver.ssl.key-store-password=changeit")
            .arg("-Dserver.ssl.key-store-type=PKCS12")
            .arg("-Dserver.ssl.key-alias=suite")
            .arg("-Djdk.tls.maxHandshakeMessageSize=65536")
            .arg("-jar")
            .arg(&i.jar);
        let mut server = Proc::spawn(
            java,
            "the suite server",
            work.join("suite-server.log"),
            [socket],
        )?;
        let api = format!("{base}/api/runner/available");
        let ca = pki_dir.join("ca.pem");
        wait_until("the suite API answering", 600, &mut server, || {
            status_of(&api, &ca) == Some(200)
        })?;
        Ok((server, base))
    })?;
    say(&format!("suite: up at {base}"));
    Ok(Suite {
        base,
        _mongo: mongo,
        _server: server,
    })
}

/// The HTTP status of a GET of `url` (verifying against `ca`), or none when nothing answered.
fn status_of(url: &str, ca: &Path) -> Option<u16> {
    let out = child("curl")
        .args([
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "--max-time",
            "10",
            "--cacert",
        ])
        .arg(ca)
        .arg(url)
        .stdin(Stdio::null())
        .output()
        .ok()?;
    String::from_utf8_lossy(&out.stdout)
        .trim()
        .parse()
        .ok()
        .filter(|c| *c != 0)
}

/// The body of a GET of `url` (verifying against `ca`).
fn body_of(url: &str, ca: &Path) -> Res<String> {
    capture(
        child("curl")
            .args(["-fsS", "--max-time", "15", "--cacert"])
            .arg(ca)
            .arg(url),
        &format!("GET {url}"),
    )
}

// ---------------------------------------------------------------------------------------------
// THE SUBJECT
// ---------------------------------------------------------------------------------------------

/// A named file the gate provides; unset or missing is a failure.
fn named(var: &str) -> Res<PathBuf> {
    let path = std::env::var_os(var)
        .map(PathBuf::from)
        .ok_or_else(|| format!("{var} is unset: the conformance gate exports it"))?;
    if path.is_absolute() && path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{var}={} does not name an absolute file",
            path.display()
        ))
    }
}

struct Subject {
    issuer: String,
    admin: String,
    _busbar: Proc,
    _jwks: Proc,
}

/// The rig-only operator module: built from this repository's example and packed unsigned.
fn operator_pack(plugins: &Path, work: &Path, log: &Path) -> Res<PathBuf> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace = root.parent().map(Path::to_path_buf).unwrap_or(root);
    // The workspace's own target directory, so the gate's release build of the dependencies is reused
    // (`cargo run` replaced itself with this driver, so it holds no lock on it).
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| workspace.join("target"));
    run(
        child(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            // A library example (Cargo.toml), built here as the cdylib it is loaded as.
            .args([
                "rustc",
                "--locked",
                "--release",
                "-p",
                "busbar-auth-oidc-plugin",
                "--example",
                "oidf_operator",
                "--crate-type",
                "cdylib",
            ])
            .arg("--target-dir")
            .arg(&target)
            .current_dir(&workspace),
        "building the rig-only operator module",
        log,
    )?;
    let examples = target.join("release/examples");
    let exact = examples.join(format!(
        "{}oidf_operator{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ));
    // The uplifted name, else the hashed one cargo leaves beside it.
    let lib = if exact.is_file() {
        exact
    } else {
        fs::read_dir(&examples)
            .map_err(|e| format!("{}: {e}", examples.display()))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .find(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with(&format!("{}oidf_operator-", std::env::consts::DLL_PREFIX))
                        && n.ends_with(std::env::consts::DLL_SUFFIX)
                })
            })
            .unwrap_or(exact)
    };
    if !lib.is_file() {
        return Err(format!(
            "the operator module was not built at {}",
            lib.display()
        ));
    }
    let packer = named("BUSBAR_PLUGIN_PACK_BIN")?;
    let pack = plugins.join("busbar-oidf-operator.tar.gz");
    run(
        child(packer)
            .args(["pack", "--native", "--lib"])
            .arg(&lib)
            .args([
                "--name",
                "busbar-oidf-operator",
                "--alias",
                "oidf-operator",
                "--kind",
                "auth",
                "--publisher",
                "busbar-oidf-rig",
                "--allow-unsigned",
                "--out",
            ])
            .arg(&pack)
            .env_remove("BUSBAR_SIGN_KEY")
            .current_dir(work),
        "packing the operator module (unsigned)",
        log,
    )?;
    Ok(pack)
}

struct Keys {
    as_key: EcKey,
    clients: [ClientKey; 2],
}

fn client_id(n: usize) -> String {
    format!("oidf-client-{}", n + 1)
}

fn boot_subject(
    work: &Path,
    pki_dir: &Path,
    keys: &Keys,
    callback: &str,
    log: &Path,
) -> Res<Subject> {
    let dir = work.join("subject");
    let plugins = dir.join("plugins");
    mkdir(&plugins)?;
    // The engine and this repository's pack are each copied into the stage, then held to the sha256 the gate named
    // beside them, and only the copies boot: what was hashed is what runs.
    let bin = dir.join("busbar");
    fs::copy(named("BUSBAR_CONFORMANCE_SUBJECT")?, &bin).map_err(|e| format!("the engine: {e}"))?;
    subject_digest::held_to_named(
        "BUSBAR_CONFORMANCE_SUBJECT_SHA256",
        std::env::var("BUSBAR_CONFORMANCE_SUBJECT_SHA256")
            .ok()
            .as_deref(),
        &sha256_file(&bin)?,
    )?;
    let mut packs: Vec<(String, PathBuf)> = Vec::new();
    let own = plugins.join("busbar-auth-oidc.tar.gz");
    fs::copy(named("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN")?, &own)
        .map_err(|e| format!("this repository's pack: {e}"))?;
    subject_digest::held_to_named(
        "BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256",
        std::env::var("BUSBAR_CONFORMANCE_SUBJECT_PLUGIN_SHA256")
            .ok()
            .as_deref(),
        &sha256_file(&own)?,
    )?;
    packs.push(("busbar-auth-oidc".to_owned(), own));
    for companion in COMPANIONS {
        let var = format!(
            "BUSBAR_CONFORMANCE_PACK_{}",
            companion.to_ascii_uppercase().replace('-', "_")
        );
        let dest = plugins.join(format!("{companion}.tar.gz"));
        fs::copy(named(&var)?, &dest).map_err(|e| format!("the {companion} pack: {e}"))?;
        packs.push((companion.to_owned(), dest));
    }
    packs.push((
        "busbar-oidf-operator".to_owned(),
        operator_pack(&plugins, work, log)?,
    ));
    let mut fetch_pins = Vec::new();
    for (name, path) in &packs {
        fetch_pins.push(json!({ "url": format!("https://plugins.example/{name}.tar.gz"), "sha256": sha256_file(path)? }));
    }

    // The AS signing key (base64 PKCS#8 DER, read through the `file` secret source) and the
    // deployment's signing input (core's at-rest key derives from it).
    let as_der = dir.join("as.key.der");
    run(
        child("openssl")
            .args(["pkcs8", "-topk8", "-nocrypt", "-outform", "DER", "-in"])
            .arg(&keys.as_key.pem)
            .arg("-out")
            .arg(&as_der),
        "openssl pkcs8",
        log,
    )?;
    let der = fs::read(&as_der).map_err(|e| e.to_string())?;
    let as_b64 = dir.join("as.key.b64");
    write(
        &as_b64,
        base64::engine::general_purpose::STANDARD.encode(der),
    )?;
    let signing_input = dir.join("signing-input");
    write(
        &signing_input,
        capture(
            child("openssl").args(["rand", "-hex", "32"]),
            "openssl rand",
        )?
        .trim(),
    )?;

    // The issuer's key set on a loopback TLS port of its own, for the OIDC module.
    let jwks_dir = dir.join("jwks");
    mkdir(&jwks_dir)?;
    write(
        &jwks_dir.join("jwks"),
        json!({ "keys": [keys.as_key.public_jwk(AS_KID)] }).to_string(),
    )?;
    let ca = pki_dir.join("ca.pem");
    let (jwks, jwks_url) = retry_bind(|| {
        let (socket, jwks_port) = reserve_port()?;
        let mut stub = child("openssl");
        stub.args(["s_server", "-quiet", "-WWW", "-accept"])
            .arg(format!("127.0.0.1:{jwks_port}"))
            .arg("-cert")
            .arg(pki_dir.join("leaf.pem"))
            .arg("-key")
            .arg(pki_dir.join("leaf.key"))
            .arg("-cert_chain")
            .arg(pki_dir.join("ca.pem"))
            .current_dir(&jwks_dir);
        let mut jwks = Proc::spawn(stub, "the JWKS stub", work.join("jwks-stub.log"), [socket])?;
        let jwks_url = format!("https://127.0.0.1:{jwks_port}/jwks");
        wait_until("the JWKS stub serving", 30, &mut jwks, || {
            status_of(&jwks_url, &ca) == Some(200)
        })?;
        Ok((jwks, jwks_url))
    })?;

    let ca_pem = fs::read_to_string(&ca).map_err(|e| e.to_string())?;
    let clients: Vec<Value> = keys
        .clients
        .iter()
        .enumerate()
        .map(|(n, k)| {
            json!({
                "client_id": client_id(n),
                "redirect_uris": [callback, format!("{callback}?dummy1=lorem&dummy2=ipsum")],
                "jwks": { "keys": [k.public_jwk(&client_id(n))] },
            })
        })
        .collect();
    let config_path = dir.join("config.yaml");
    write(
        &dir.join("providers.yaml"),
        format!("{RESOURCE_MODEL}:\n  protocol: jev\n  base_url: \"https://127.0.0.1:9\"\n"),
    )?;
    let (busbar, issuer, admin, meta_url) = retry_bind(|| {
        let (data_socket, data) = reserve_port()?;
        let (admin_socket, admin_port) = reserve_port()?;
        let issuer = format!("https://127.0.0.1:{data}");
        let admin = format!("http://127.0.0.1:{admin_port}");
        let config = json!({
            "config_version": 1,
            "listen": format!("127.0.0.1:{data}"),
            "tls": { "cert": { "file": pki_dir.join("chain.pem") }, "key": { "file": pki_dir.join("leaf.key") } },
            "admin_listen": format!("127.0.0.1:{admin_port}"),
            "admin_listen_insecure_transport": { "accept": ["plaintext"], "reason": "OIDF conformance rig: loopback admin plane" },
            "public_url": issuer,
            "secrets": { "file": { "module": "file" } },
            "store": { "module": "sqlite", "settings": { "db_path": dir.join("store.db") } },
            "providers": { RESOURCE_MODEL: { "api_key": "none" } },
            "plugins": {
                "enabled": true,
                "dir": plugins,
                // Only for the rig-only operator module (examples/oidf_operator.rs); every other pack is the
                // gate's harness-signed pack.
                "trust": { "allow_untrusted": true },
                "fetch": fetch_pins,
            },
            "outbound": { "block_private_addresses": false },
            "issuer": {
                "default_grant": [SCOPE],
                "fapi2": true,
                "signing_key": { "file": as_b64 },
                "key_id": AS_KID,
                "clients": clients,
            },
            // The protected resource: the decisions plane's own model listing (route 5,
            // `GET /busbar/decisions/v1/models`, answered by the plane with no upstream), bound to the
            // issuer's origin (CC-53: core issues only for a plane route's audience).
            "decisions": {
                "routes": { RESOURCE_ROUTE: { "audience": issuer } },
                "models": { RESOURCE_MODEL: { "provider": RESOURCE_MODEL } },
            },
            "auth": {
                "chain": ["keys", "oauth-resource"],
                "admin_auth": ["oidf-operator"],
                "signing_key": { "file": signing_input },
                "role_bindings": {
                    "issuer": { SCOPE: { "allowed_decisions": [RESOURCE_MODEL] } },
                    "oauth-resource": { SCOPE: { "allowed_decisions": [RESOURCE_MODEL] } },
                    "oidf-operator": { "operator": { "admin_scope": "full" } },
                },
            },
            "identity-providers": {
                "oauth-resource": {
                    "module": "oidc",
                    "settings": {
                        "issuer": issuer,
                        "audience": issuer,
                        "jwks_url": jwks_url,
                        "ca_cert_pem": ca_pem,
                        "role_claim": "scope",
                    },
                },
                "oidf-operator": { "module": "oidf-operator", "settings": {}, "max_admin_scope": "full" },
            },
        });
        write(
            &config_path,
            serde_json::to_string_pretty(&config).map_err(|e| e.to_string())? + "\n",
        )?;
        let mut cmd = child(&bin);
        cmd.arg("-c")
            .arg(&config_path)
            .arg("--providers")
            .arg(dir.join("providers.yaml"))
            .current_dir(&dir);
        match std::env::var("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY") {
            Ok(key) if !key.trim().is_empty() => {
                cmd.env("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY", key.trim());
            }
            _ => {
                cmd.env_remove("BUSBAR_TEST_HARNESS_FIRST_PARTY_KEY");
            }
        }
        let mut busbar = Proc::spawn(
            cmd,
            "busbar",
            work.join("busbar.log"),
            [data_socket, admin_socket],
        )?;
        let meta_url = format!("{issuer}/.well-known/oauth-authorization-server");
        wait_until(
            "busbar serving its authorization-server metadata",
            180,
            &mut busbar,
            || status_of(&meta_url, &ca) == Some(200),
        )?;
        Ok((busbar, issuer, admin, meta_url))
    })?;
    let meta: Value = serde_json::from_str(&body_of(&meta_url, &ca)?)
        .map_err(|e| format!("the AS metadata: {e}"))?;
    write(&work.join("as-metadata.json"), meta.to_string())?;
    if meta.get("issuer").and_then(Value::as_str) != Some(issuer.as_str()) {
        return Err(format!(
            "the AS metadata names issuer {:?}, configured {issuer}",
            meta.get("issuer")
        ));
    }
    if meta.get("pushed_authorization_request_endpoint").is_none() {
        return Err(
            "the AS metadata advertises no PAR endpoint: the FAPI 2.0 posture is not on".to_owned(),
        );
    }
    say(&format!("subject: up, issuer {issuer}, admin {admin}"));
    Ok(Subject {
        issuer,
        admin,
        _busbar: busbar,
        _jwks: jwks,
    })
}

// ---------------------------------------------------------------------------------------------
// THE PLAN CONFIG AND THE RUNNER
// ---------------------------------------------------------------------------------------------

fn browser(subject: &Subject, suite_base: &str, click: Value) -> Value {
    let callback = json!({
        "task": "The AS redirected to the suite's callback",
        "match": format!("{suite_base}/test/a/{ALIAS}/callback*"),
        "optional": true,
        "commands": [["wait", "id", "submission_complete", 15]],
    });
    let error_page = json!({
        "task": "The AS refused the authorization request with its error page",
        "match": format!("{}/authorize*", subject.issuer),
        "optional": true,
        "commands": [["wait", "xpath", "//*", 10, "Authorization error", "update-image-placeholder"]],
    });
    let consent = json!({
        "task": "busbar's consent screen (the operator)",
        "match": format!("{}/oauth/consent*", subject.admin),
        "optional": true,
        "commands": [click],
    });
    // One entry, matched by the URL the browser starts at (the authorization endpoint); its tasks are
    // matched page by page as the browser follows the redirects (to the admin origin's consent page,
    // then back through the authorization endpoint to the suite's callback).
    json!([{ "match": format!("{}/*", subject.issuer), "tasks": [consent, error_page, callback] }])
}

fn plan_config(subject: &Subject, suite_base: &str, keys: &Keys) -> Value {
    let client = |n: usize| {
        json!({
            "client_id": client_id(n),
            "scope": SCOPE,
            "jwks": { "keys": [keys.clients[n].private_jwk(&client_id(n))] },
            "dpop_signing_alg": "ES256",
        })
    };
    json!({
        "alias": ALIAS,
        "description": "busbar core authorization server (FAPI 2.0 posture) via auth-oidc",
        "server": { "discoveryUrl": format!("{}/.well-known/oauth-authorization-server", subject.issuer) },
        "client": client(0),
        "client2": client(1),
        "resource": {
            "resourceUrl": format!("{}{RESOURCE_PATH}", subject.issuer),
            "resourceMethod": "GET",
        },
        "browser": browser(subject, suite_base, json!(["click", "id", "approve"])),
        "override": {
            "fapi2-security-profile-final-user-rejects-authentication": {
                "browser": browser(subject, suite_base, json!(["click", "id", "deny"])),
            },
            // Nobody approves on the first showing; the repeat showing of the same pushed request
            // carries id="revisit", and only then is Approve pressed.
            "fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds": {
                "browser": browser(subject, suite_base, json!(["click", "xpath", "//*[@id='revisit']/following::button[@id='approve']", "optional"])),
            },
        },
    })
}

/// Run the release's runner over the plan; its exit status and log.
fn run_plan(i: &Instrument, suite: &Suite, config: &Path, export: &Path, log: &Path) -> Res<i32> {
    fresh_dir(export)?;
    let out = fs::File::create(log).map_err(|e| format!("{}: {e}", log.display()))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let mut child = child(&i.python)
        .arg(i.scripts.join("run-test-plan.py"))
        .arg("--export-dir")
        .arg(export)
        .args(["--no-parallel", "--verbose", PLAN])
        .arg(config)
        .current_dir(&i.scripts)
        .env("PYTHONPATH", &i.deps)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .env("CONFORMANCE_SERVER", format!("{}/", suite.base))
        .env("CONFORMANCE_SERVER_MTLS", format!("{}/", suite.base))
        .env("CONFORMANCE_DEV_MODE", "1")
        .env("DISABLE_SSL_VERIFY", "1")
        .env("CI", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::from(out))
        .stderr(Stdio::from(err))
        .spawn()
        .map_err(|e| format!("the runner did not start: {e}"))?;
    let deadline = Instant::now() + PLAN_BUDGET;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status.code().unwrap_or(-1)),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_secs(5)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "the runner did not finish within {}s",
                    PLAN_BUDGET.as_secs()
                ));
            }
            Err(e) => return Err(format!("the runner could not be polled: {e}")),
        }
    }
}

// ---------------------------------------------------------------------------------------------
// READING THE SUITE'S OWN RESULTS
// ---------------------------------------------------------------------------------------------

/// Every module the runner listed under `N modules to test:` (`  [p:i] <module>`).
fn planned_modules(log: &str) -> Res<Vec<String>> {
    let lines: Vec<&str> = log.lines().collect();
    let mut modules = Vec::new();
    let mut lists = 0;
    let mut at = 0;
    while at < lines.len() {
        let count = lines[at]
            .trim()
            .strip_suffix("modules to test:")
            .and_then(|head| head.split_whitespace().last())
            .and_then(|n| n.parse::<usize>().ok());
        at += 1;
        let Some(count) = count else {
            continue;
        };
        lists += 1;
        let mut listed = 0;
        while listed < count && at < lines.len() {
            let Some(module) = listed_module(lines[at]) else {
                break;
            };
            modules.push(module);
            listed += 1;
            at += 1;
        }
        if listed != count {
            return Err(format!(
                "the runner listed {listed} modules under its own count of {count}"
            ));
        }
    }
    if lists == 0 {
        return Err("the runner listed no plan modules (`N modules to test:`)".to_owned());
    }
    Ok(modules)
}

/// The module of one `  [p:i] <module>` line.
fn listed_module(line: &str) -> Option<String> {
    let open = line.find('[')?;
    let (index, module) = line[open + 1..].split_once("] ")?;
    let numbered = index
        .split(':')
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let module = module.trim();
    (numbered && !module.is_empty()).then(|| module.to_owned())
}

/// Every `test-log-*.json` of the plan export zips in `export`, unpacked with the pinned Python.
fn exported(i: &Instrument, export: &Path, log: &Path) -> Res<Vec<Value>> {
    // Address members by ZipInfo, not filename. Even two entries with the same
    // archive path must reach judge separately instead of overwriting each other.
    const UNPACK_LOGS: &str = r#"
import pathlib, shutil, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as archive:
    for n, entry in enumerate(archive.infolist()):
        if not entry.is_dir() and pathlib.PurePosixPath(entry.filename).match("test-log-*.json"):
            path = pathlib.Path(sys.argv[2]) / f"{n}.json"
            with archive.open(entry) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst)
"#;
    let unpacked = export.join("unpacked");
    fresh_dir(&unpacked)?;
    let mut docs = Vec::new();
    let mut zips = Vec::new();
    for entry in fs::read_dir(export).map_err(|e| format!("{}: {e}", export.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|x| x == "zip") {
            zips.push(path);
        }
    }
    zips.sort();
    for (n, zip) in zips.iter().enumerate() {
        let dest = unpacked.join(n.to_string());
        fresh_dir(&dest)?;
        run(
            child(&i.python)
                .args(["-I", "-c", UNPACK_LOGS])
                .arg(zip)
                .arg(&dest),
            &format!("unpacking {}", zip.display()),
            log,
        )?;
        for entry in fs::read_dir(&dest).map_err(|e| format!("{}: {e}", dest.display()))? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            docs.push(serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?);
        }
    }
    Ok(docs)
}

/// One module's outcome, as the suite reports it.
struct Outcome {
    module: String,
    status: String,
    result: String,
    why: String,
}

/// The suite's own words for anything but a clean pass.
fn why(doc: &Value) -> String {
    let mut seen: Vec<String> = Vec::new();
    for e in doc
        .get("results")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let r = e.get("result").and_then(Value::as_str).unwrap_or("");
        if matches!(
            r,
            "FAILURE" | "WARNING" | "REVIEW" | "SKIPPED" | "INTERRUPTED"
        ) {
            let src = e.get("src").and_then(Value::as_str).unwrap_or("?");
            let msg: String = e
                .get("msg")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .chars()
                .take(160)
                .collect();
            let line = format!("{r} {src}: {msg}");
            if !seen.contains(&line) {
                seen.push(line);
            }
        }
    }
    seen.truncate(4);
    seen.join(" / ")
}

/// OWNER RULING (MAIN, 9 Dec 2026: "if it matches spec it's a pass"), for this ONE module: client 2
/// presents a request_uri pushed by client 1. RFC 9126 s4 / RFC 6749 s4.1.2.1 let the server refuse
/// it with an error page and no redirect; the suite then records REVIEW (its browser captured the
/// page). [`spec_refusal`] checks the captured response mechanically and only then is the module a
/// PASS. Every other REVIEW stays a fail.
const SPEC_REFUSAL_MODULE: &str =
    "fapi2-security-profile-final-par-attempt-to-use-request_uri-for-different-client";

/// [`SPEC_REFUSAL_MODULE`]: its REVIEW is the spec's refusal, from the suite's own log alone: the only non-success
/// condition is the suite's `ExpectInvalidRequestUriErrorPage` REVIEW; the browser's request to the
/// authorization endpoint as client 2 with a request_uri was answered HTTP 400, `text/html`, naming
/// `invalid_request_uri`, carrying no `location` header (when the log records headers); the browser
/// completed on that same authorization URL (no redirect followed); and the suite's callback was
/// never reached after it. `Err` names the first check that fails.
fn spec_refusal(doc: &Value) -> Result<String, String> {
    let results: &[Value] = doc
        .get("results")
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice);
    let field = |e: &Value, k: &str| e.get(k).and_then(Value::as_str).unwrap_or("").to_owned();
    let mut reviews = 0;
    for e in results {
        let r = field(e, "result");
        let src = field(e, "src");
        match r.as_str() {
            "REVIEW" if src == "ExpectInvalidRequestUriErrorPage" => reviews += 1,
            "FAILURE" | "WARNING" | "REVIEW" | "SKIPPED" | "INTERRUPTED" => {
                return Err(format!("{r} {src} besides the refusal"));
            }
            _ => {}
        }
    }
    if reviews != 1 {
        return Err(format!(
            "expected one ExpectInvalidRequestUriErrorPage REVIEW, found {reviews}"
        ));
    }
    let client2 = format!("client_id={}", client_id(1));
    let (at, request) = results
        .iter()
        .enumerate()
        .rev()
        .find(|(_, e)| {
            field(e, "src") == "WebRunner"
                && field(e, "http") == "request"
                && field(e, "request_uri").contains("/authorize?")
                && field(e, "request_uri")
                    .split(['?', '&'])
                    .any(|param| param == client2)
                && field(e, "request_uri").contains("request_uri=")
        })
        .ok_or("no browser request to the authorization endpoint as client 2")?;
    let url = field(request, "request_uri");
    let when = request.get("time").and_then(Value::as_u64).unwrap_or(0);
    let response = results[at + 1..]
        .iter()
        .find(|e| field(e, "src") == "WebRunner" && field(e, "http") == "response")
        .ok_or("no browser response to that request")?;
    if response.get("response_status_code").and_then(Value::as_u64) != Some(400) {
        return Err("the refusal is not HTTP 400".into());
    }
    if !field(response, "response_content_type").starts_with("text/html") {
        return Err("the refusal is not an HTML error page".into());
    }
    if !field(response, "response_content").contains("<code>invalid_request_uri</code>") {
        return Err("the error page does not name invalid_request_uri".into());
    }
    let located = response
        .get("response_headers")
        .and_then(Value::as_object)
        .is_some_and(|h| h.keys().any(|k| k.eq_ignore_ascii_case("location")));
    if located {
        return Err("the refusal carries a location header".into());
    }
    let stayed = results[at + 1..].iter().any(|e| {
        field(e, "src") == "WebRunner"
            && field(e, "browser") == "complete"
            && field(e, "url") == url
            && e.get("response_status_code").and_then(Value::as_u64) == Some(400)
    });
    if !stayed {
        return Err("the browser did not complete on the authorization URL".into());
    }
    let called_back = results.iter().any(|e| {
        e.get("time").and_then(Value::as_u64).unwrap_or(0) >= when
            && field(e, "msg").starts_with("Incoming HTTP request to ")
            && field(e, "msg").contains("/callback")
    });
    if called_back {
        return Err("the suite's callback was reached after the refusal".into());
    }
    Ok("REVIEW judged PASS by owner ruling 9 Dec (spec refusal: HTTP 400 text/html invalid_request_uri, no location, no redirect, no callback)".into())
}

fn judge(planned: &[String], docs: &[Value]) -> Res<Vec<Outcome>> {
    let mut by_name = BTreeMap::new();
    for doc in docs {
        let name = doc
            .pointer("/testInfo/testName")
            .and_then(Value::as_str)
            .ok_or("exported result has no module name")?;
        if by_name.insert(name, doc).is_some() {
            return Err(format!("duplicate result for module {name}"));
        }
    }
    let mut rows = Vec::new();
    for module in planned {
        let Some(doc) = by_name.remove(module.as_str()) else {
            rows.push(Outcome {
                module: module.clone(),
                status: "NO-EXPORT".to_owned(),
                result: String::new(),
                why: "the plan export carries no result for this module".to_owned(),
            });
            continue;
        };
        let text = |p: &str| {
            doc.pointer(p)
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned()
        };
        let (status, mut result) = (text("/testInfo/status"), text("/testInfo/result"));
        let mut reason = why(doc);
        if module == SPEC_REFUSAL_MODULE && status == "FINISHED" && result == "REVIEW" {
            match spec_refusal(doc) {
                Ok(judged) => {
                    say(&format!("module {module}: {judged}"));
                    "PASSED".clone_into(&mut result);
                    reason = judged;
                }
                Err(not) => reason = format!("{reason} / not the spec's refusal: {not}"),
            }
        }
        rows.push(Outcome {
            module: module.clone(),
            status,
            result,
            why: reason,
        });
    }
    if let Some(name) = by_name.keys().next() {
        return Err(format!("unexpected result for module {name}"));
    }
    Ok(rows)
}

// ---------------------------------------------------------------------------------------------
// THE RUN
// ---------------------------------------------------------------------------------------------

struct Ran {
    rows: Vec<Outcome>,
    runner_exit: i32,
}

fn run_all(out: &Path, work: &Path) -> Res<Ran> {
    let log = out.join("rig.log");
    say(&format!(
        "host: {}",
        fs::read_to_string("/etc/os-release")
            .unwrap_or_default()
            .lines()
            .find(|l| l.starts_with("PRETTY_NAME"))
            .unwrap_or("?")
    ));
    let instrument = stage(work, &log)?;
    let pki_dir = work.join("pki");
    mkdir(&pki_dir)?;
    pki(&pki_dir, &log)?;
    let keys = Keys {
        as_key: EcKey::generate(&pki_dir, "as", &log)?,
        clients: [
            ClientKey::Rsa(RsaKey::generate(&pki_dir, "client1", &log)?),
            ClientKey::Ec(EcKey::generate(&pki_dir, "client2", &log)?),
        ],
    };
    let suite = start_suite(&instrument, work, &pki_dir, &log)?;
    let callback = format!("{}/test/a/{ALIAS}/callback", suite.base);
    let subject = boot_subject(work, &pki_dir, &keys, &callback, &log)?;
    let config = work.join("plan-config.json");
    let plan = plan_config(&subject, &suite.base, &keys);
    write(
        &config,
        serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?,
    )?;
    let export = out.join(unique_name("export"));
    let runner_log = work.join("runner.log");
    say(&format!("runner: {PLAN}"));
    let runner_exit = run_plan(&instrument, &suite, &config, &export, &runner_log)?;
    say(&format!("runner: exited {runner_exit}"));
    let text = fs::read_to_string(&runner_log).map_err(|e| format!("runner.log: {e}"))?;
    let planned = planned_modules(&text)?;
    let docs = exported(&instrument, &export, &log)?;
    Ok(Ran {
        rows: judge(&planned, &docs)?,
        runner_exit,
    })
}

fn report(rows: &[Outcome]) -> Value {
    let total = rows.len() as u64;
    let passed = rows
        .iter()
        .filter(|r| r.status == "FINISHED" && r.result == "PASSED")
        .count() as u64;
    let skipped = rows.iter().filter(|r| r.result == "SKIPPED").count() as u64;
    json!({
        "schema": REPORT_SCHEMA,
        "kind": "conformance",
        "origin": "third-party",
        "suite": { "name": "openid/conformance-suite", "version": SUITE_TAG, "commit": SUITE_COMMIT },
        "passed": passed,
        "total": total,
        "failed": total - passed - skipped,
        "skipped": skipped,
        "controls": { "control": "not-run", "negative_control": "not-run", "baseline": Value::Null },
    })
}

/// The row the gate ran (`CONFORMANCE_SUITE`, the suites.tsv id): `fapi2`, or `oidf-oauth2`, the
/// registry's label for the same plan and run (the suite has no plain OAuth2 server plan).
fn row() -> &'static str {
    match std::env::var("CONFORMANCE_SUITE").as_deref() {
        Ok("oidf-oauth2") => "oidf-oauth2",
        _ => "fapi2",
    }
}

fn verdict(status: &str, armed: bool, reason: &str) -> Value {
    let subject = std::env::var("BUSBAR_CONFORMANCE_SUBJECT_TEXT").unwrap_or_default();
    json!({
        "suite": row(),
        "status": status,
        "armed": armed,
        "standard": STANDARD,
        "plan": format!("{PLAN} (OP); subject: {subject}"),
        "spec_version": format!("OIDF conformance-suite {SUITE_TAG} ({SUITE_COMMIT}; image {SERVER_INDEX})"),
        "reason": reason,
    })
}

fn main() -> ExitCode {
    let Some(out) = std::env::var_os("CONFORMANCE_OUT") else {
        eprintln!("oidf: CONFORMANCE_OUT is unset");
        return ExitCode::FAILURE;
    };
    let out = match std::path::absolute(out) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("oidf: CONFORMANCE_OUT: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = mkdir(&out) {
        eprintln!("oidf: {e}");
        return ExitCode::FAILURE;
    }
    let work = match work_dir(&out) {
        Ok(work) => work,
        Err(e) => {
            eprintln!("oidf: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ran = run_all(&out, &work).and_then(|ran| {
        publish(&out.join("report.json"), &report(&ran.rows).to_string())?;
        Ok(ran)
    });
    let (verdict_doc, pass) = match ran {
        Ok(ran) => {
            let bad: Vec<String> = ran
                .rows
                .iter()
                .filter(|r| !(r.status == "FINISHED" && r.result == "PASSED"))
                .map(|r| format!("{} {}/{}: {}", r.module, r.status, r.result, r.why))
                .collect();
            for r in &ran.rows {
                say(&format!("module {} {}/{}", r.module, r.status, r.result));
            }
            let passed = ran.rows.len() - bad.len();
            let reason = format!(
                "{passed}/{} PASSED (runner exit {}){}{}",
                ran.rows.len(),
                ran.runner_exit,
                if bad.is_empty() { "" } else { "; not passed: " },
                bad.join("; ")
            );
            let pass = bad.is_empty() && !ran.rows.is_empty();
            (
                verdict(if pass { "pass" } else { "fail" }, true, &reason),
                pass,
            )
        }
        Err(e) => (verdict("fail", true, &e), false),
    };
    // Process logs beside the verdict, for diagnosis.
    for name in [
        "runner.log",
        "busbar.log",
        "suite-server.log",
        "mongod.log",
        "jwks-stub.log",
        "as-metadata.json",
        "plan-config.json",
    ] {
        let from = work.join(name);
        if from.is_file() {
            let _ = fs::copy(&from, out.join(name));
        }
    }
    let _ = fs::copy(
        work.join("subject/config.yaml"),
        out.join("subject-config.yaml"),
    );
    // The keys, the subject config and the allow_untrusted plugins dir go with the run.
    let _ = fs::remove_dir_all(&work);
    let text = format!("{verdict_doc:#}");
    if let Err(e) = publish(&out.join("verdict.json"), &text) {
        eprintln!("oidf: {e}");
        return ExitCode::FAILURE;
    }
    println!("{text}");
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
