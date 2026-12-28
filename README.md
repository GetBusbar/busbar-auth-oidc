# busbar-auth-oidc

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

The OpenID Connect `kind: auth` plugin for [Busbar](https://getbusbar.com). It verifies bearer JWTs against an
identity provider's JWKS and maps a claim onto the identity's groups. With a `browser_login` block it also serves
hosted browser sign-in (authorization code with PKCE). Canonical name `busbar-auth-oidc-plugin`, config alias
`oidc`. It is **not linked into the default Busbar 1.6.0 binary**: install it as a signed plugin tarball in
`plugins.dir`.

| kind | alias | crate | plugin version | requires |
|---|---|---|---|---|
| `auth` | `oidc` | `busbar-auth-oidc-plugin` | 1.6.0 | Busbar 1.6.0+ |

## Installation and enabling (Busbar 1.6.0)

Put the signed `busbar-auth-oidc-plugin-<version>-<target>.tar.gz` in the plugin directory and enable plugin
loading:

```yaml
plugins:
  enabled: true
  dir: plugins        # directory holding the signed .tar.gz packages
  # fetch: ...        # optional: let Busbar download pinned packages; see docs/plugins.md
```

First-party tarballs verify with no extra trust configuration. Busbar embeds ECDSA P-256 plugin root keys. These
verify the keys document carried in each tarball, which authorizes the release signer of the sealed release
manifest that lists the package. `busbar --list-plugins` shows the package in the plugin inventory; it reads
package manifests without opening their libraries. Run `busbar --validate` to check the config against the plugin. For package signing and verification, see
[docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

The plugin speaks Busbar 1.6's MIN-3 plugin interface through `busbar-plugin-sdk`. Busbar releases before 1.6.0
use an older auth ABI and refuse to load it. Plugin and host versions are separate, so pin both explicitly in
production. If you are upgrading an existing deployment, see the
[1.6 migration guide](https://getbusbar.com/docs/migration-1-6/).

## Configuration (1.6.0 YAML)

Define a named provider under `identity-providers:` with `module: oidc`, then refer to it by bare name in
`auth.chain` (data plane) and/or `auth.admin_auth` (admin plane). Claim-to-grant mapping is keyed by the same
name under `auth.role_bindings`.

```yaml
identity-providers:
  corp-oidc:                       # the NAME is the instance; `module:` is the plugin behind it
    module: oidc
    settings:
      issuer: "https://login.microsoftonline.com/<tenant-id>/v2.0"
      audience: "<client-id>"
      role_claim: groups
      subject_claim: oid           # Entra ID: pin the tenant-wide `oid` instead of pairwise `sub`
      scopes: [profile]            # Entra includes `oid` in an id_token only with `profile`
    # max_admin_scope: ...         # per-provider admin ceiling, enforced by core

auth:
  chain: [corp-oidc]               # OIDC only; adding built-in `keys` also needs `auth.signing_key` and an admin mint path (e.g. `admin_auth: [admin-tokens]`)
  role_bindings:
    corp-oidc:
      "<idp-group>": { allowed_pools: [<pool>] }
```

For a verifier-only deployment you need just `issuer`, `audience` and any verification settings. Hosted browser
sign-in at `/auth/token` also needs a `browser_login` block on the provider, a top-level `public_url` (absolute
`https`, or `http` on a loopback host) and `auth.signing_key`. Busbar pins the redirect origin from the configured
`authorization_endpoint` or the endpoint discovered at open. If neither supplies a usable URL, browser login
stays unavailable until a reload supplies one. The flow also needs a usable token
endpoint, configured or discovered. See
[docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md#auth) for the
full `identity-providers:`, `auth.chain`, `auth.role_bindings` and `browser_login` reference.

### Settings

| Setting | Type | Required | Default | Notes |
|---|---|---|---|---|
| `issuer` | string (URL) | yes | — | The IdP's issuer, exact-matched against the JWT `iss`. Must be a nonblank `http`/`https` URL with no query, fragment, control characters or surrounding whitespace. The issuer, audience and other required claims must fit a 65,536-byte compact JWT after JSON escaping and base64url encoding. Even a minimal ES256 token allows only 49,071 bytes of payload JSON. |
| `audience` | string | yes | — | Must be one of the values in the bearer's `aud` claim. Other audiences may appear beside it (RFC 9068). Blank is refused. |
| `jwks_url` | string (URL) | no | discovered | The JWKS endpoint (`http`/`https`). When omitted, it is resolved at `open` from `<issuer>/.well-known/openid-configuration`, and a discovery failure refuses the boot. |
| `role_claim` | string | no | `groups` | The claim mapped onto the identity's groups. Use `roles` for Entra app roles. |
| `subject_claim` | `"sub"` \| `"oid"` | no | `sub` | The one immutable claim pinned as this issuer's principal: `sub` (standard OIDC) or `oid` (Microsoft Entra ID). Only the pinned claim supplies the principal, and a token missing it is refused. Browser-login ID-token validation still reads and checks `sub` (see below). The plugin never falls back to the other claim. |
| `jwks_ttl_secs` | unsigned integer | no | `3600` | Refresh interval hint returned by `refresh` as `F_NEXT_REFRESH_S` (minimum effective value 1 s); core owns the actual refresh schedule and any minimum floor. A key the held set does not name asks core for an earlier refresh, subject to `auth.unknown_key_refresh_s`. |
| `ca_cert_pem` | CA (bound by core) | no | — | The issuer's own root CA. Core binds it as a trust anchor (`{"$trust": n}`) and it becomes the **sole** trust anchor for every request the plugin sends; public roots are not used. |
| `client_id` | string | no | `audience` | The OAuth `client_id` for browser login. The login `id_token` must list it as its only audience and, if `azp` is present, match it there. |
| `client_secret` | secret (bound by core) | no | — | Core binds it as a secret reference (`{"$secret": n}`). The plugin reads the value only for the token exchange's form body and wipes it afterward. Omit it for a public client. |
| `scopes` | list of strings | no | `[]` | Extra scopes requested at browser login, in addition to `openid`, which is always sent. Each entry must be one RFC 6749 §3.3 scope token. `null` is not accepted. |
| `authorization_endpoint` | string (URL) | no | discovered | The IdP authorize endpoint for browser login, fixed at open. Use an absolute `https` URL (or `http` on a loopback host) without a fragment. |
| `token_endpoint` | string (URL) | no | discovered | The IdP token endpoint for the browser-login code exchange (`http`/`https`, no fragment). |

Settings validation:

- **Unknown keys are refused.** A typo or stray key fails at boot instead of being ignored.
- **Blank optional strings are refused.** Omit the key instead of leaving it empty.
- **`null` is treated as absent** for optional settings other than `scopes`, and is dropped with a report line.
- **Refusals do not echo values.** Every refusal is an `R_CONFIG` line. A refusal for one key has the form
  `settings.<key>: <reason>`. Settings that are not a JSON object are refused as a whole with a `settings: ...`
  line.
- **Retired settings are dropped.** `open` and `check` read the settings through one migration step on every load
  path (boot, reload, admin install). The retired `jwks_min_refetch_secs` is dropped with a report line, because
  core now rate-limits the refetch of an unknown key (`auth.unknown_key_refresh_s`). Its value must still be `null` or a non-negative whole
  number; any other value is refused, not dropped. Settings that are already
  canonical are parsed once and not rewritten.

## Behavior

### Bearer verification

- **Issuer routing.** Each provider in a chain claims only tokens that name its own issuer:
  - A bearer that is not a JWT, or a JWT whose `iss` is another issuer (or missing), is `NOT_MINE`. It is logged
    and passed to the next auth in the chain. The unverified `iss` only selects the provider, and no key is
    fetched for it.
  - A JWT naming this provider's `issuer` is verified in full: signature, the RS256/ES256 allow-list, `aud`, and
    `exp`/`nbf` with a 60 s clock skew. Explicit ID/event `typ` headers (`id_token`, `id+jwt`, `secevent+jwt`,
    `logout+jwt`), a non-null `events` claim (RFC 8417 event and logout tokens, whatever their `typ`), OIDC
    identity hash claims (`at_hash`, `c_hash`, `s_hash`), key-bound `cnf` claims (this verifier does not check
    proof-of-possession), and Microsoft Entra groups overage markers (`_claim_names.groups` or `hasgroups: true`
    when `role_claim` is `groups`) are also rejected; `nonce` is permitted because some
    IdPs copy it into `typ: JWT` access tokens (so authorization-code ID tokens that
    omit hash claims and carry `typ: JWT` or no `typ` with a matching `aud` must still be separated by using
    distinct `audience` values). A `typ` that is not a string is a malformed header; `null` counts as absent.
    Any failure refuses the token, is logged with the reason, and stops the chain.
  - A token that no provider claims is refused at the end of the chain.
- **Algorithms.** Only `RS256` (RSA, a 2048–8192-bit modulus) and `ES256` (EC P-256) are accepted. The plugin
  refuses `none` and `HS*`. A key verifies only when its `use` is absent, `null` or exactly `sig`. Signatures are
  checked through the host's crypto, and the plugin links no crypto library.
- **Pure compute.** `verify` makes no requests. It answers `KEYS_STALE` when no key set is held, when the held
  set names no key for the token's `kid`, or, for a token with no `kid`, when the set has no single unambiguous
  usable key for its algorithm. Core may then refresh once and ask again. If core declines the refresh under
  `auth.unknown_key_refresh_s`, or the second answer is again `KEYS_STALE`, the token is refused.
- **Verdict facts.** The answer states the token's `exp` (`F_EXPIRES_AT_S` and the live-until fact) and its
  audience when the token names exactly one and it is 1 to 512 bytes long. Core owns the verdict cache, keyed on
  the auth instance, the policy epoch and a hash of the credential, and bounded by that `exp`.
- **One credential.** A request presenting more than one Bearer is refused, not guessed at. The `authorization`
  line is declared as the credential carrier, so core strips it upstream whatever the verdict.
- **Groups.** The configured `role_claim` becomes the identity's groups. Core's `auth.role_bindings` resolves them
  to grants and admin scope, and the plugin asserts identity only, never policy. A `null` claim means no groups;
  other values that are not strings are skipped with a warning.

### Principal identity

Verified identities use the form `oidc-v2:<base64url-no-padding(issuer)>:<pinned-subject-claim-value>`. Encoding
the exact issuer keeps URL separators out of subject paths, and pinning a single claim per issuer means `oid` and
`sub` can never collide inside one issuer's namespace. Key rotation, token renewal, display-name changes and
provider aliases do not change a principal.

`issuer`, `audience`, `client_id` and `subject_claim` are declared principal-domain fields
(`x-busbar-principal-domain-fields`). Changing any of them on an existing provider requires an explicit principal
transition.

This format replaces the earlier `oidc:<oid-or-sub>` identity, and no fallback to the old namespace exists. Every
OIDC actor changes, including:

- actor-scoped idempotency and recovery records;
- synthetic governance keys and quota buckets;
- self-key bindings and personal groups;
- privacy caller references.

Historical audit and usage records keep their original identities. Reconcile state only where the original issuer
is known, and never merge or alias ambiguous historical identities automatically. Self-issued keys and their limits
and revocations need explicit operator reconciliation, so that a renamed identity cannot reset its quota or bypass
an earlier revocation.

### Key sets and discovery

- **At `open`.** The plugin runs OIDC discovery if any of `jwks_url`, `authorization_endpoint` or
  `token_endpoint` is omitted:
  - If `jwks_url` is omitted, a discovery failure refuses boot.
  - If `jwks_url` is configured, the failure is logged and boot continues.

  The initial key-set fetch is best effort; core retries it through `refresh`.
- **On `refresh`.** When a key source is already known (configured `jwks_url` or previously discovered `jwks_uri`),
  the key set is fetched and published first before discovery is refreshed, so a slow discovery endpoint cannot
  block key rotation. The last good document is kept if a fetch fails. `refresh` reports `jwks_ttl_secs` as its
  `F_NEXT_REFRESH_S` hint (core owns the scheduling policy and any floor). Browser login uses the
  authorization endpoint configured or discovered at open. Reload to pick up a new or changed redirect endpoint.
  Login can still retry discovery for the token endpoint when it holds no document.
- **Key withdrawal.** A successful `{"keys":[]}` response withdraws all signing keys. So does a set whose
  well-formed keys are all of a type the plugin cannot verify, such as `OKP` or `AKP`, which are structurally
  validated first.
- **Rejected key sets.** The previous set is kept when a fetch fails or when the document is not a JSON object or
  has no `keys` array. The same applies to a document with duplicate top-level member names, more than 256 keys,
  or only malformed entries. A JWK with duplicate member names is a malformed entry, and its valid siblings can
  still be published. A key set containing private or symmetric key material is refused outright, even in an entry
  that repeats its `kty`.
- **Body limit.** Response bodies from the IdP are capped at 1 MiB.
- **Unusable discovered endpoints.** The plugin ignores a discovered login URL with a fragment, an unsupported
  scheme or a plaintext authorization URL outside loopback and logs a warning. Among endpoint members, only an
  unusable `jwks_uri` makes the whole document unusable.

### Browser login

`login` is the authorization-code flow with PKCE (S256). The steps:

1. Core mints the state key and the nonce.
2. The plugin mints its PKCE pair with the host's `random` and `digest`, and keeps the verifier in the login state,
   which core seals.
3. The authorization endpoint is sent to the browser as a redirect. Existing query parameters keep their values,
   except those whose names the plugin generates.
4. A callback that repeats `error`, `code`, or `iss`, carries one that is not UTF-8, or presents an `iss`
   that does not match the configured issuer is refused before any token request.

ID-token validation follows
[OpenID Connect Core §3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation):

- The `id_token` must carry a numeric `iat`; fractional values are accepted and no age limit applies.
- It must carry a nonblank ASCII `sub` of at most 255 characters, even when `subject_claim: oid` is set.
- Its `aud` must name only `client_id`. Repeats of the client ID are allowed, and any other audience is declined
  even when `azp` matches.

A token-endpoint answer that is not a JSON object, or whose `id_token` is missing or not a string, is a protocol
failure (an outage), never a decline. When the answer repeats a member name, the last one counts.

### Outages are not bad credentials

A token is refused (401) only for what is wrong with it: its signature, its claims, or a key the held set still
cannot supply after core's refresh (or when core declines that refresh under its rate limit): no key matching its
`kid` or, for a token without a `kid`, no single usable key for its algorithm. If the IdP cannot be reached, a
bearer verify **fails** with the reason and a browser login answers with an outage. This covers:

- a failed JWKS fetch;
- a failed discovery fetch when no configured `jwks_url` or previously discovered key source can stand in (otherwise
  refresh logs a warning and keeps using that source);
- a retry held off by the rate limit after a failure;
- an unreadable host clock.

At the token endpoint, only an RFC 6749 §5.2 credential error (a 400/401 whose `error` is one of §5.2's codes)
declines a login; any other non-2xx answer is an outage. A readable provider `Retry-After` goes with a login
outage through the host's identity buffer, and the host applies its own delay bounds. A missing or invalid hint, or
a buffer too small for its metadata, keeps the host's default delay, and the token exchange is not retried.

## Security

- **No transport stack of its own.** The plugin has no HTTP client, TLS stack, sockets or crypto library. Every
  request goes out as a host FETCH Need, every signature is checked by the host, and the host's destination guard
  enforces scheme and address rules. The plugin applies no plaintext rule of its own, so a configured plaintext
  `jwks_url` loads and the guard decides at fetch time.
- **Egress classes.** `issuer`, `jwks_url` and `token_endpoint` are declared `fetch` endpoint positions, and
  `check` declares the URLs they produce:
  - A fetch to an origin (scheme, host, port) the operator wrote uses the operator-infrastructure class, so a
    private identity provider is reachable. This covers the discovery document at the issuer's origin, the
    configured key set and token endpoint, and discovered URLs at those origins.
  - A fetch to any other origin, such as a key set served only from a host named by discovery, uses the ordinary
    class: open-web with public roots for discovery and key sets (or the default class with `ca_cert_pem` as the
    sole anchor when configured), and the default class for the token exchange. Private and loopback destinations
    are blocked there unless `outbound.block_private_addresses: false`.
- **Destination refusals.** A destination refusal fails the fetch with diagnostic `BUSBAR-oidc-4031`
  (`idp-destination-refused`, documented in [docs/diagnostics.json](docs/diagnostics.json)). It is logged once per
  endpoint role per instance and names the role and the refused host.
- **Secret handling.** `client_secret` and `ca_cert_pem` reach the plugin only as core-bound references. The
  secret is read at the one step that sends it and is wiped afterward. Decoded JWT bytes, fetched bodies and header
  values, and the encoded token-exchange form use wiped buffers (`SecureVec`). JWT JSON decoding uses inline
  scratch of up to 2 KiB, wiped on drop, and spills larger inputs to `SecureVec`. Verified
  identity fields (subject, display name, groups) are returned as ordinary strings.
- **No unsafe code in the logic crate.** `busbar-auth-oidc` is `#![forbid(unsafe_code)]`. The only `unsafe` is
  inside the SDK's `export!` macro in the cdylib adapter.
- **Parser strictness.** A JOSE header that is not a JSON object, a JWKS that is not an object, and a `keys`
  entry that is not an object are refused or skipped as RFC 7515 §4 and RFC 7517 §5 require.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md), not in public issues.

## Design

This repository is a two-crate Cargo workspace:

- `auth-oidc/` (`busbar-auth-oidc`) holds all the OIDC logic and the plugin header. It exports no symbol, so a
  custom build can link it statically.
- `auth-oidc-plugin/` (`busbar-auth-oidc-plugin`) is the `cdylib` adapter. With the `dropped-in` feature it
  exports the single `busbar_plugin` symbol that Busbar loads in-process (`dlopen`, not a separate process).

The plugin implements `verify`, `login` and `refresh`. It holds the last accepted key set and discovery document
and the authorization endpoint from open. Core owns the verdict cache, secret redaction, refresh scheduling, single-flight and rate limiting, and
the login outage page. The plugin stores no data of its own, so it has no data marker.

## Build

`rust-toolchain.toml` pins the toolchain. The only Busbar crate dependency is `busbar-plugin-sdk`, a git
dependency selected by tag: the workspace `Cargo.toml` names the same tag as `.busbar-ref`, and `Cargo.lock`
records the resolved commit. The other runtime
dependencies are `base64`, `sonic-rs`/`serde`, `url`, `time` and `percent-encoding`.

```sh
cargo build --release --locked -p busbar-auth-oidc-plugin --lib --features dropped-in
# -> target/release/libbusbar_auth_oidc_plugin.{so,dylib}
```

First-party releases are packed unsigned and then sealed by the release process (`busbar-plugin-pack
release-manifest`, `envelope` and `seal`). The `busbar` publisher is reserved for sealed packages, so do not sign
a build as `busbar` directly. A custom build signs under its own publisher, which operators trust through
`plugins.trust.publishers`. See
[docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging):

```sh
BUSBAR_SIGN_KEY="$YOUR_SIGNING_KEY" busbar-plugin-pack pack \
    --lib target/release/libbusbar_auth_oidc_plugin.so \
    --name busbar-auth-oidc-plugin --alias oidc --kind auth \
    --version 1.6.0 --publisher acme \
    --out busbar-auth-oidc-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack --allow-unsigned` produces a tarball that
Busbar loads only under `plugins.trust.allow_untrusted: true`, and only from a publisher Busbar does not know: an
unsigned package claiming `busbar` or a publisher configured in `plugins.trust.publishers` is refused. That setting is off by default, and every untrusted
admission is audited. Busbar refuses the following even with the opt-in:

- invalid signatures from known publishers;
- altered packages;
- revoked keys;
- incompatible ABIs.

Publisher trust grants no extra runtime permissions.

## Tests and conformance

- **Unit tests** (`auth-oidc/src/tests.rs` and `auth-oidc/src/tests/`) cover the claim rules, the JWKS and
  discovery readers, settings shapes, verify, login and refresh. They run over a scripted host with no network
  I/O. `auth-oidc/src/tests/custody.rs` checks credential-buffer custody contracts (borrowed parsing and buffer
  release before network waits).
- **Kind conformance cases** ([testing/conformance/cases.toml](testing/conformance/cases.toml)) run against the
  built cdylib image with `busbar-plugin-conformance --kind auth`. They exercise the generic auth suite, real RS256
  tokens checked against a scripted JWKS, and settings conversion.
- **Wire goldens** (`auth-oidc-plugin/tests/wire_golden.rs`) drive the linked crate (`busbar_auth_oidc::PLUGIN`)
  through its real ABI entry points.
- **Browser-login cases** on the loaded image cover:
  - authorization-code completion with S256 PKCE;
  - nonce and issuer binding;
  - audience and token-time rejection;
  - provider denial and outage facts;
  - callback errors;
  - wiping on cancellation.
- **OIDF rig** (`auth-oidc-plugin/examples/oidf_conformance/`) is a separate driver for the OpenID Foundation
  FAPI2 conformance suite.

## Contributing and license

Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md).
Licensed under [Apache-2.0](LICENSE); see [NOTICE](NOTICE).
