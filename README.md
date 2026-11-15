<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-oidc

The OIDC auth module as a droppable busbar plugin: a cdylib exporting the auth C ABI. Drop it in the plugins folder and add oidc to auth.chain with its settings nested under it.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `oidc` | `busbar-auth-oidc-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

**This plugin's version: 1.6.0.** (Versioned in this repo — see
[Versioning](#versioning) below.)

[![Coverage](https://codecov.io/gh/GetBusbar/busbar-auth-oidc/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-auth-oidc)
[![Release](https://img.shields.io/github/v/release/GetBusbar/busbar-auth-oidc)](https://github.com/GetBusbar/busbar-auth-oidc/releases)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

The first-party, signed `kind: auth` plugin for
[busbar](https://getbusbar.com): verifies a caller's identity by checking
a bearer JWT against an OpenID Connect identity provider's JWKS — real
signature verification (RS256 and ES256 on [`ring`](https://github.com/briansmith/ring),
no `jsonwebtoken`/`rsa`), issuer/audience/expiry/not-before checks, and a
claim-to-role mapping — then hands busbar a `Principal` it can bind to
virtual keys and roles.

It is a `cdylib` exporting one door, `busbar_plugin_door`, on busbar's auth
memory ABI (via
[`busbar-contract`](https://github.com/GetBusbar/busbar/tree/main/crates/busbar-contract)),
and is loaded in-process by busbar as a signed plugin — `dlopen`'d, not
spawned as a separate process. A build can also link the same door in.

- **Verifying who's calling**: define an entry under `identity-providers:`
  with its `settings:` pointed at an IdP (Entra ID, Okta, Auth0, Keycloak,
  or any standards-compliant OIDC provider) and reference it by name from
  `auth.chain` — `identity-providers: { corp-oidc: { module: oidc,
  settings: {...} } }` + `auth: { chain: [keys, corp-oidc] }`. Every
  request's bearer token is verified
  against the IdP's live JWKS — the plugin never trusts an unsigned
  claim.
- **Several identity providers in one chain** (`auth.chain` or
  `auth.admin_auth`): each token is routed by its issuer, as a
  multi-issuer OIDC resource server routes it. A bearer that is not a JWT,
  or a JWT whose `iss` is not this provider's `issuer` (or names none), is
  not this provider's: it passes to the next auth in the chain, logged
  (the unverified `iss` only picks which provider judges the token, and no
  key is fetched for it). A JWT naming this provider's `issuer` is this
  provider's alone: verified in full (signature against its JWKS, the
  RS256/ES256 allow-list, `aud`, `exp`/`nbf` with 60 s skew), and any
  failure refuses it, logged with the reason, and stops the chain; it
  never falls through to another provider. A token no provider claims is
  refused at the chain's end.
- **Mapping claims to busbar identity**: the configured role claim (e.g.
  `groups`) becomes the `Principal`'s roles, which busbar's virtual-key
  and policy layer can then gate on — so an operator's existing IdP
  groups drive busbar access without a second identity system.
- **Outages are not bad credentials**: a token is refused (401) only for
  what is wrong with it — its signature, its claims, a kid absent from the
  key set the IdP last answered. When the IdP cannot be had (its JWKS or
  discovery fetch fails, or the rate limit is holding the retry off after a
  failure, or the host clock is unreadable) a bearer verify FAILS with the
  reason and a browser login answers the outage; at the token endpoint only
  an RFC 6749 §5.2 credential error (a 400/401 whose `error` is one of
  §5.2's codes) declines a login, any other non-2xx is an outage. A readable provider `Retry-After`
  accompanies a login outage through the host's identity buffer. The host
  applies its existing delay bounds; a missing or invalid hint, or a buffer
  too small for its metadata, keeps the host's default delay without
  retrying the token exchange.

### Versioning

This plugin's version is set in this repo. `1.6.0` puts it on the busbar
1.6 line, above every 1.5.5-era release of it (`v1.0.x`), so an operator's
version floor or rollback pin never downgrades onto one. Compatibility with
busbar is stated separately: **requires busbar 1.6.0+** (it speaks busbar
1.6's memory ABI through `busbar-contract`, pinned in `.busbar-ref`; busbar
1.5.x speaks an older auth ABI and refuses to load it). Pin both versions
explicitly in production; do not assume they move together.


### Design

This repo is a same-repo, 2-crate Cargo workspace: `auth-oidc/` (the
`busbar-auth-oidc` library — the real OIDC logic, no plugin ABI) and
`auth-oidc-plugin/` (the `busbar-auth-oidc-plugin` cdylib adapter).

`auth-oidc-plugin/src/lib.rs` is a thin adapter: it re-exports the logic
crate and, inside a small `#[allow(unsafe_code)]` module, invokes
`busbar_contract::export_door!(busbar_auth_oidc::door::door)`, which emits
the image's one symbol, `busbar_plugin_door` (the memory-ABI door). The
module and its settings parsing live in the logic crate.
All the actual OIDC logic — JWKS fetch/cache, JWT verification, claim
policy — lives in the `busbar-auth-oidc` library crate (`auth-oidc/`, a
same-repo sibling crate; see [Dependencies](#dependencies) below), so a
custom build can also link that logic statically instead of going
through the plugin ABI.

`jwks_url` in the config is optional: when omitted, it is resolved at
boot (the host's `ready`, after `open` and before any listener binds)
via the issuer's OIDC discovery document, so boot fails
loudly if discovery can't find it rather than deferring the failure to
the first request. The document is asked for again a day later and on
every `refresh`. The previous document serves during rediscovery and remains available if that fetch fails.

## Config

| Setting | Required | Default | Notes |
|---|---|---|---|
| `issuer` | yes | — | The IdP's OIDC issuer URL, exact-matched against the JWT's `iss` claim: a token naming another issuer passes to the next auth in the chain, a token naming this one is verified in full. A blank value is refused at load. |
| `audience` | yes | — | The audience a bearer's `aud` claim must contain (busbar's registered client/resource identifier at the IdP); other audiences beside it are allowed (RFC 9068). A blank value is refused at load. |
| `jwks_url` | no | discovered from `issuer` | The IdP's JWKS endpoint. Must be an `https` URL, including loopback hosts; plaintext URLs fail validation and open. When omitted, resolved at boot via OIDC discovery (`<issuer>/.well-known/openid-configuration`); a discovery failure refuses the boot. |
| `role_claim` | no | `groups` | The claim mapped onto the resulting `Principal`'s roles; set `roles` to use Entra app-roles instead. |
| `jwks_min_refetch_secs` | no | `60` | JWKS refetch rate-limit (seconds) — the bound on how often a kid-rotation refetch can occur. |
| `jwks_ttl_secs` | no | `3600` | JWKS cache TTL (seconds). |
| `ca_cert_pem` | no | — | An extra root CA (PEM) to trust for the JWKS/discovery HTTPS fetch, in addition to the built-in public (webpki) roots; the OS trust store is not consulted — for a private CA or a test fixture (this is exactly what `tests/e2e.rs` uses to trust its own self-signed local JWKS server). |
| `client_id` | no | `audience` | The OAuth `client_id` presented on the browser-login authorize URL and token exchange; the login's `id_token` must name it in `aud` (and in `azp` when it carries one, OIDC Core §3.1.3.7). |
| `client_secret` | no | — | A SECRET REFERENCE (never the secret itself): the host resolves it and lends it at `open`, and the plugin sends it only in the token exchange's form body (sealed by the SDK, wiped after). Absent for a public client. |
| `scopes` | no | `[]` | Extra OAuth scopes requested at browser login, on top of the always-sent `openid`. A blank entry is refused at load. Entra ID needs `profile` here: it puts `oid` in an id_token only then, and its `sub` is pairwise per application, so without it login identities would not match bearer identities (`oid`). |
| `authorization_endpoint` | no | discovered from `issuer` | The IdP authorize endpoint for browser login. When omitted, taken from the issuer's discovery document (fetched at boot when `jwks_url` is omitted too, else on the first browser login), which must name it over https (plain http only to loopback); absent and undiscoverable means browser login is refused (token verification is unaffected). A login the host lends no nonce is refused. |
| `token_endpoint` | no | discovered from `issuer` | The IdP token endpoint for the browser-login code exchange. Discovered like `authorization_endpoint` when omitted. |

A discovered `jwks_uri`, `token_endpoint` or `authorization_endpoint` that
is not https (plain http only to loopback), or one the host's destination
guard refuses, is refused naming its host and the rule, and raised once
per opened module as the declared diagnostic `BUSBAR-4031` (a `refresh`
that re-opens the module with new settings or a new secret may raise it
again), which the host audits.

Unknown config fields are rejected (`deny_unknown_fields`) — a typo'd or
stray key fails loudly at boot instead of being silently ignored.
Every settings refusal is a `settings[.<key>]: <reason>` line (rendered by
the host under the provider's name), and never quotes a settings value.

Compared with 1.5.5, validation and open refuse optional string settings
that are present but blank (omit them to select the default), and refuse
`jwks_min_refetch_secs: 0`. They also check configured URL schemes:
`issuer` and `authorization_endpoint` require HTTPS or HTTP to loopback;
`token_endpoint` permits HTTPS or HTTP to a private or loopback host.
The host still applies its destination guard (`advanced.block_private_addresses`
with `advanced.allow_destinations`, the one setting that governs every outbound
connection: an IdP on a private network is reached by listing its host there),
and discovery and JWKS fetches still require TLS. Response size and UTF-8 errors now identify
the discovery document, JWKS, or token response whose body failed.

### Differences from 1.5.5

The 1.5.5 core registers OIDC as an external `auth-oidc` plugin on the
1.0 version line (`plugins.yaml:96–103`); it does not contain the OIDC
parser. The historical plugin source at `v1.0.6` supplies the comparisons
below. The core registry does not pin an exact plugin patch release.
Valid provider responses and non-blank scopes retain their behavior.
An explicitly configured plaintext `jwks_url`, including loopback, now fails
validation and open. Previously it loaded but could never fetch keys because
JWKS retrieval already required HTTPS. Configure HTTPS before upgrading.

A successful `{"keys":[]}` JWKS response authoritatively withdraws all signing
keys. The previous key set is retained only for actual fetch or malformed-document
failures, within the existing stale ceiling. Already cached credential verdicts
retain their existing bounded TTL; the admin cache flush clears them.

For malformed inputs:

- A blank `scopes` entry (empty or whitespace only) is refused at load as
  `settings.scopes[<index>]: is blank`, and a blank scope a login requests
  is left out of the authorize URL. The 1.0 plugin sent it as an empty scope-token,
  which RFC 6749 §3.3 does not allow and a strict provider refuses.
- A JWT whose JOSE header is not a JSON object (an array, say) is refused
  as malformed. RFC 7515 §4 requires an object; The 1.0 plugin read `alg` and `kid`
  from an array header's elements.
- A JWKS document that is not a JSON object is refused, and a `keys` entry
  that is not a JSON object is skipped like any other unusable entry
  (RFC 7517 §5). The 1.0 plugin read a key from an array entry's elements.
- A token response that is not a JSON object, or that names `id_token`,
  `access_token` or `refresh_token` twice or with a value that is neither
  a string nor `null`, is refused as malformed. The 1.0 plugin found no `id_token`
  in a non-object or mistyped body and took the last of a repeated one.
  Every token the response carries is decoded straight into memory that
  is wiped when it is dropped; no token-response decoder scratch copy is
  left behind. JWT byte decoding also wipes partially decoded buffers on
  errors, including a payload decoded before a malformed signature.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)); `rust-toolchain.toml` pins
the version CI uses. busbar is a pinned git dependency (see
[Dependencies](#dependencies) below).

```sh
cargo build --release      # cdylib: target/release/libbusbar_auth_oidc_plugin.{so,dylib}
cargo test                 # unit tests + the end-to-end loader/JWKS/JWT test (see tests/e2e.rs)
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

`busbar-auth-oidc` (`auth-oidc/`) is a same-repo crate; `auth-oidc-plugin`
depends on it as a normal workspace path dependency (`../auth-oidc`).

The one [busbar](https://github.com/GetBusbar/busbar) crate either crate
names is `busbar-contract` — the plugin contract, whose `abi::sdk` module
carries the export macros. `busbar-plugin-loader` is a dev-dependency only,
for the linked + dropped-in conformance test and the end-to-end test. Both
are **git dependencies pinned to one busbar commit**: the `rev` in every
`Cargo.toml` must equal field 1 of `.busbar-ref` (busbar-release's heal keeps
them in step). No sibling checkout of busbar is needed to build or test; the
live end-to-end test (`tests/e2e.rs`) runs core's published `busbar` and
`busbar-plugin-pack` release binaries at `.busbar-ref`, named by `BUSBAR_BIN`
and `BUSBAR_PLUGIN_PACK_BIN` (plugin CI exports both; either unset fails the
test). It packs the plugin unsigned (`--allow-unsigned`) and boots busbar with
the audited, default-off `plugins.trust.allow_unsigned: true`.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_auth_oidc_plugin.so \
    --name busbar-auth-oidc-plugin --alias oidc --kind auth \
    --version 1.6.0 --publisher busbar \
    --license Apache-2.0 \
    --out busbar-auth-oidc-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_unsigned: true`.

Drop the resulting tarball into busbar's configured `plugins.dir` and
set:

```yaml
identity-providers:
  corp-oidc:                 # the NAME is the instance; `module:` is the plugin behind it
    module: oidc
    settings:
      issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0"
      audience: "<client-id>"
      role_claim: groups
      scopes: [profile]      # Entra puts `oid` in an id_token only with `profile` (see `scopes`)
    # max_admin_scope:       # per-provider admin ceiling; OMITTED = the most restrictive
                             # (read-only). Never widen an external IdP to `full` casually.

auth:
  chain: [keys, corp-oidc]   # built-ins (`keys`, `admin-tokens`) are referenced bare
```

Claim-to-role mapping is keyed by that same provider name:

```yaml
auth:
  role_bindings:
    corp-oidc:
      "<sso-group>": { group: engineering }
```

— see [`docs/configuration.md`](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md#auth-plugins)
for the full `identity-providers:` / `auth.chain` config reference.

## Tests

`cargo test` runs `auth-oidc/`'s hermetic unit tests (`auth-oidc/src/tests.rs`
and `auth-oidc/src/tests/` — the JWT/JWKS logic, the settings parsing
`open` makes (`tests/open_tests.rs`: empty/malformed/missing-required-field/
unknown-field config, a non-https `jwks_url`), discovery, the caches and the
door, all without any network I/O) and `auth-oidc-plugin`'s tests: the
conformance suite (`auth-oidc-plugin/tests/conformance.rs`, the linked and
the dropped-in door) and the end-to-end test in
`auth-oidc-plugin/tests/e2e.rs`. Both crates' tests run under a
workspace-wide `cargo test`.

The end-to-end test is NOT a stub: it stands up a genuine local HTTPS
JWKS server (a real self-signed certificate minted with `rcgen`, served
over a real `rustls` TLS listener on `127.0.0.1`), mints a real
ES256-signed JWT with `ring`, and `dlopen`s the actually-built
`busbar-auth-oidc-plugin` cdylib over `busbar-plugin-loader`'s real
`kind: auth` C ABI seam — the same seam busbar's engine uses. It proves,
entirely offline (no external IdP, no Docker service):

- a genuine JWKS fetch over real TLS, trusted via the plugin's own
  `ca_cert_pem` config field;
- genuine ES256 signature verification (a token signed by the fixture's
  key is accepted and its claims mapped to a `Principal`; a token signed
  by a *different* key with the same `kid` is rejected);
- the full claim → `Principal` mapping (the subject from `oid`, else
  `sub`, as 1.5.5 took it; `name`/`preferred_username`; the configured
  role claim) survives the round trip across the
  real C ABI, not just in-process Rust calls;
- a load-time config error (empty config, or config missing a required
  field) surfaces back across the ABI as a clean `Err`, never a panic or
  a silently-succeeded load.

Build under `cargo test --workspace`-equivalent (i.e. a normal `cargo
build` first, or just `cargo test`, which builds the cdylib as part of
the test run) so the e2e test finds the library; it self-skips with a
message if the cdylib isn't present locally, but hard-fails under CI
(`CI` env var set) instead of silently skipping — this is the only
over-the-ABI coverage of the `kind: auth` dlopen seam and must never
quietly vanish.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.

### Issuer-qualified principal identity

Verified identities use `oidc-v2:<base64url-no-padding(issuer)>:<oid-or-sub>`. The exact verified issuer is encoded; the existing immutable `oid`-before-`sub` selection and original subject bytes are preserved. Encoding only the issuer keeps URL separators out of self-serve subject paths while preserving existing invalid-subject refusals. Key rotation, token renewal, display-name changes and provider aliases do not change this identity.

This replaces the former `oidc:<oid-or-sub>` identity. Every OIDC actor changes, including actor-scoped idempotency/recovery records, synthetic governance keys and quota buckets, self-key bindings and personal groups, and privacy caller references. Historical audit/usage records retain their original identities. Before rollout, reconcile state only where the original issuer is known; ambiguous historical identities must not be automatically merged or aliased. Existing self-issued keys and their limits/revocations need explicit operator reconciliation so a newly named identity does not silently reset personal quota or bypass a prior revocation. Coordinate replacement of linked and dropped verifier instances and prior verdict caches. No fallback to the old actor namespace is provided.
