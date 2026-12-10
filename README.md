<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-oidc

The OIDC auth plugin verifies bearer tokens. Define a provider with module oidc and its verification settings under identity-providers, then add the provider's name to auth.chain. With a browser_login block and an https public_url it also serves hosted redirect sign-in at /auth/token.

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
a bearer JWT against an OpenID Connect identity provider's JWKS: signature
verification (RS256 and ES256, through the host's crypto: the plugin links no
crypto library), issuer/audience/expiry/not-before checks, and a
claim-to-group mapping, then hands busbar a verified identity it can bind to
virtual keys and roles. On busbar 1.6.0 it verifies bearer tokens, and it also serves hosted browser sign-in
by redirect (authorization code with PKCE) at `/auth/token` when its provider has a `browser_login` block
(see `browser_login` in [docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md)).
Hosted sign-in needs top-level `public_url` (absolute `https`, or `http` on a loopback host) and
`auth.signing_key`, and the provider's settings must name an `authorization_endpoint` (an `issuer` alone
does not qualify).

It is a `cdylib` exporting one symbol, `busbar_plugin`, over busbar's MIN-3
plugin interface (`busbar-plugin-sdk`), and is loaded in-process by busbar as a
signed plugin: `dlopen`'d, not spawned as a separate process. A build can also
link the same plugin in.

- **Verifying who's calling**: define an entry under `identity-providers:`
  with its `settings:` pointed at an IdP (Entra ID, Okta, Auth0, Keycloak,
  or any standards-compliant OIDC provider) and reference it by name from
  `auth.chain` — `identity-providers: { corp-oidc: { module: oidc,
  settings: {...} } }` + `auth: { chain: [keys, corp-oidc] }`. The plugin verifies
  bearer tokens from this issuer against the signing keys it already holds.
  Core can reuse the cached verdict on later requests.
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
  `groups`) becomes the identity's groups, which busbar's virtual-key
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
1.6's MIN-3 plugin interface through `busbar-plugin-sdk`, pinned in `.busbar-ref`; busbar
1.5.x speaks an older auth ABI and refuses to load it). Pin both versions
explicitly in production; do not assume they move together.



### Design

This repo is a same-repo, 2-crate Cargo workspace: `auth-oidc/` (the
`busbar-auth-oidc` library: the real OIDC logic, which emits the plugin's `PLUGIN`
header) and `auth-oidc-plugin/` (the `busbar-auth-oidc-plugin` cdylib adapter).

`auth-oidc-plugin/src/lib.rs` is `busbar_plugin_sdk::export!(busbar_auth_oidc::PLUGIN)`
and nothing else; the one `unsafe` token a plugin crate cannot avoid is inside that
macro. The logic crate is `#![forbid(unsafe_code)]` and exports no symbol, so a custom
build can link it statically instead of loading the image.

The plugin implements `verify`, `login` and `refresh`:

- `verify` is pure compute over the keys already fetched: it makes no request. A key id
  the held key set does not name answers `KEYS_STALE`, and core refreshes once and asks again.
- `refresh` re-fetches the key set and, if any endpoint is omitted from settings, the
  issuer's discovery document. It states when to run again (`jwks_ttl_secs`).
- `login` is the browser authorization-code flow. It is served as hosted sign-in on busbar 1.6.0 when the provider has a
  `browser_login` block. Core mints the state key and the nonce, and the plugin mints
  its own PKCE pair with the host's `random` and `digest` and keeps the verifier in the
  login's STATE (sealed by core).

The plugin holds the last accepted key set and discovery document. Core owns
the verdict cache (keyed on the credential bytes and bounded by the token's `exp`, which
`verify` states), secret redaction, refresh scheduling and rate limiting, and the login
outage page. Core also coalesces concurrent refresh requests.

At `open`, the plugin attempts OIDC discovery if any of `jwks_url`,
`authorization_endpoint`, or `token_endpoint` is omitted. Discovery failure refuses boot
when `jwks_url` is omitted. With a configured `jwks_url`, the plugin logs the discovery
failure and continues. Fetching the key set at `open` is best effort. Core can retry the
fetch through `refresh`, including when verification returns `KEYS_STALE`. While any
endpoint is omitted, each `refresh` retries discovery and keeps the last document if the fetch
fails. Browser login also retries discovery when it needs an omitted endpoint and no
discovery document is held.

## Config

The browser-login settings (`client_id`, `client_secret`, `scopes`, `authorization_endpoint`, `token_endpoint`) apply only to a host that runs the login flow. Hosted browser sign-in is served on busbar 1.6.0; a verifier-only deployment (no `browser_login`) needs only `issuer`, `audience` and the verification settings.

| Setting | Required | Default | Notes |
|---|---|---|---|
| `issuer` | yes | — | The IdP's OIDC issuer URL, exact-matched against the JWT's `iss` claim: a token naming another issuer passes to the next auth in the chain, a token naming this one is verified in full. A blank value is refused at load. |
| `audience` | yes | — | The audience a bearer's `aud` claim must contain (busbar's registered client/resource identifier at the IdP); other audiences beside it are allowed (RFC 9068). A blank value is refused at load. |
| `jwks_url` | no | discovered from `issuer` | The IdP's JWKS endpoint (an http(s) URL; whether plaintext may be dialed is the host's destination guard's). When omitted, resolved at `open` via OIDC discovery (`<issuer>/.well-known/openid-configuration`); a discovery failure refuses the boot. |
| `role_claim` | no | `groups` | The claim mapped onto the resulting identity's groups; set `roles` to use Entra app-roles instead. |
| `subject_claim` | no | `sub` | The one immutable claim pinned for this issuer's Busbar principal: `sub` (default, standard OIDC) or `oid` (Microsoft Entra ID). Only the pinned claim is read so `oid` and `sub` never share one principal namespace; tokens missing it are refused instead of falling back. |
| `jwks_ttl_secs` | no | `3600` | How long the key set is held before `refresh` runs again (stated to core as `F_NEXT_REFRESH_S`). A key the set does not name is refreshed at once whatever this says. |
| `ca_cert_pem` | no | — | The issuer's own root CA, bound by core as a trust anchor (`{"$trust": n}`) and lent to every request the plugin sends. It pins the issuer: core trusts that CA alone for those requests, never the public roots or the other policy roots beside it. |
| `client_id` | no | `audience` | The OAuth `client_id` presented on the browser-login authorize URL and token exchange. The login's `id_token` must list this as its sole audience in `aud` and match it in `azp` when that claim is present. |
| `client_secret` | no | — | A SECRET REFERENCE bound by core (`{"$secret": n}`, from the provider's `client_secret` setting), never the secret itself: the plugin reads it through the SECRET Need at the one login step that sends it (the token exchange's form body) and wipes it after. Absent for a public client. |
| `scopes` | no | `[]` | Extra OAuth scopes requested at browser login, on top of the always-sent `openid`. Each entry must be one scope token as defined by RFC 6749 §3.3. Entra ID with `subject_claim: oid` needs `profile` here: it puts `oid` in an id_token only then, and tokens missing the pinned claim are rejected rather than falling back to pairwise `sub`. |
| `authorization_endpoint` | no | discovered from `issuer` | The IdP authorize endpoint for browser login. When omitted, the plugin looks for it in the discovery document starting at `open`. Browser login requires an authorization endpoint and a host-provided nonce. |
| `token_endpoint` | no | discovered from `issuer` | The IdP token endpoint for the browser-login code exchange. Discovered like `authorization_endpoint` when omitted. |

Browser login requires a numeric `iat` and a nonblank ASCII `sub` of at most 255 characters.
It accepts fractional `iat` values without an age limit and requires a valid `sub` even when
`subject_claim: oid` pins identity mapping to `oid`. It declines ID tokens that list any other audience
even when `azp` matches the configured `client_id`. An audience array may repeat the client ID.
[OpenID Connect Core §2](https://openid.net/specs/openid-connect-core-1_0.html#IDToken),
[§3.1.3.7](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation)

`check` declares the server-side FETCH URLs known from settings. It includes the discovery URL
when any endpoint is omitted, plus `jwks_url` and `token_endpoint` when configured, each
with the TLS mode indicated by its scheme. The authorization endpoint is sent to the browser
as a redirect. A discovered authorization URL requires HTTPS outside loopback. A discovered login endpoint that is not a usable URL (for example not http(s), or a plaintext authorization URL outside loopback) is ignored with a warning, as if the document named none; among endpoint members, only an unusable `jwks_uri` makes the document unusable. The host checks URLs learned from discovery when the plugin fetches them.

`issuer`, `jwks_url` and `token_endpoint` are declared `fetch` endpoint positions. A fetch to
an origin (scheme, host and port) the operator wrote there (the discovery document at the
issuer's origin, the configured key set and token endpoint, and any discovered URL at one of
those origins) uses the operator-infrastructure class, which `check` declares; core admits it
only because the operator wrote that host and port, and it may reach a private identity
provider. Any other origin (one only the discovery document names, such as a key set served
on another host than the issuer) keeps the ordinary class: discovery and key-set fetches use
the open-web egress class with public roots. When
`ca_cert_pem` is configured, they use the default class with that CA as their sole trust
anchor. The token exchange uses the default class. The host's destination guard enforces
scheme and address rules for these fetches. It blocks private and loopback dials in those
classes by default. Setting the global `outbound.block_private_addresses` to `false`
lifts that default block. Busbar 1.6 removed `advanced.allow_destinations`. A guard
refusal fails the fetch with diagnostic `BUSBAR-oidc-4031` (`docs/diagnostics.json`),
which names the host and the endpoint's role.

Unknown config fields are rejected: a typo'd or stray key fails loudly at boot instead of
being silently ignored. Every settings refusal is a `settings[.<key>]: <reason>` line
(`R_CONFIG`), and never quotes a settings value.

### Settings migration

There is no `migrate` method or entry: `open` and `check` read the settings through one
`migrate` module on every load path (boot, reload, admin install), and `open` returns the
canonical settings to core. Settings that are already canonical are one parse and no write.

- `jwks_min_refetch_secs` (1.5.5's bound on the plugin's own kid-rotation refetch) is dropped
  with one report line: core rate-limits the refetch of an unknown key now
  (`auth.unknown_key_refresh_s`).
- A nullable setting supplied as `null` is dropped. Omit `scopes` or supply an array of scope tokens.

The plugin holds no data of its own, so it has no data marker and nothing to refuse as newer.

### Differences from 1.5.5

- **No verdict cache here.** Core's cache serves repeats (keyed on the credential bytes, bounded
  by the token's `exp`, which `verify` states). A key rotation is KEYS_STALE: core refreshes
  once and asks again, within `auth.unknown_key_refresh_s`.
- **No plaintext, loopback or private rule, and no https-only check of `jwks_url`** in the plugin
  (see above): a configured plaintext `jwks_url` loads, and the host's guard decides at the fetch.
- A successful `{"keys":[]}` JWKS response authoritatively withdraws all signing keys. The
  previous key set is retained for a failed fetch or a structurally malformed document. The host validates cryptographic key properties when it checks a signature.
- At load, a blank optional setting or an invalid configured OAuth scope token is refused.
  A blank scope supplied at login is left out of the authorize URL (RFC 6749 §3.3).
- A JWT whose JOSE header is not a JSON object, a JWKS that is not an object and a `keys` entry
  that is not an object are refused or skipped as RFC 7515 §4 and RFC 7517 §5 say.
- A token endpoint's answer that is not a JSON object, or whose `id_token` is missing or not a
  string, is a protocol failure (an outage), never a decline.
- Decoded JWT bytes and JSON scratch space use wiped buffers. The parser borrows credential
  JSON fields from the input or guarded buffers. Verified identity fields such as the subject,
  display name, and groups are returned as ordinary strings.
- A request presenting more than one Bearer is refused rather than guessed at.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)); `rust-toolchain.toml` pins
the version CI uses. busbar is a pinned git dependency (see
[Dependencies](#dependencies) below).

```sh
cargo build --release --locked -p busbar-auth-oidc-plugin --lib --features dropped-in # cdylib: target/release/libbusbar_auth_oidc_plugin.{so,dylib}
cargo test                 # unit tests + the suites (see Tests)
cargo clippy --all-targets -- -D warnings
cargo fmt --all -- --check
```

### Dependencies

`busbar-auth-oidc` (`auth-oidc/`) is a same-repo crate; `auth-oidc-plugin`
depends on it as a normal workspace path dependency (`../auth-oidc`).

The one [busbar](https://github.com/GetBusbar/busbar) crate either crate names at runtime is
`busbar-plugin-sdk`, the plugin interface (it carries the `plugin!` and `export!`
macros); it has no busbar dev-dependency. It is a **git dependency pinned to one busbar commit**: the `rev` in every `Cargo.toml` must equal field 1 of
`.busbar-ref` (busbar-release's heal keeps them in step). No sibling checkout of busbar is needed
to build or test. The rest is what the plugin needs to do its job: `base64` (the JWT segments),
`sonic-rs` with `serde` (settings, claims, JWKS), `url` (the configured URLs), `time` (Retry-After dates), `percent-encoding` (the
authorize URL and the callback query). Credential buffers use `busbar-plugin-sdk`'s shared
`SecureVec`, including fetched bodies/header values and the encoded token-exchange form.
There is no HTTP client, TLS stack, socket
or crypto library: requests go out as FETCH Needs and signatures are checked by `Host::verify`.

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
    --out busbar-auth-oidc-plugin-1.6.0-x86_64-linux.tar.gz
```

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_untrusted: true`. This opt-in is off by default and every
untrusted admission is audited. Verified packages from Busbar or an explicitly
trusted publisher do not need the opt-in. Invalid signatures from known
publishers, altered packages, revoked keys and incompatible ABIs are refused
even with the opt-in; publisher trust grants no extra runtime permissions.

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
      subject_claim: oid     # Entra ID: pin tenant-wide `oid` instead of pairwise `sub`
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

CI runs `auth-oidc/`'s unit tests (`auth-oidc/src/tests.rs`: the claims rules, the JWKS and
discovery readers, the settings shapes, the verify path, the login and the refresh, over a scripted
host with no network I/O) and the kind conformance cases `testing/conformance/cases.toml`, run by `busbar-plugin-conformance --kind auth` (the runner built by busbar-release, `crates/busbar-release-plugin-conformance`)
against the built image: the generic auth suite plus real RS256 tokens judged against a JWKS the case scripts, and the
settings conversion. The wipe proofs (`auth-oidc/src/tests/custody.rs`) run on the sdk's allocation watch.

The loaded-image login cases cover authorization-code completion with S256 PKCE, nonce and issuer binding,
audience and token-time rejection, provider denial and outage facts, callback errors, and cancellation wiping.
These are our checks, separate from the pristine OIDF FAPI2 authorization-server plan. The full-boot hosted
sign-in flow still requires QA evidence; neither these scripted cases nor the FAPI2 plan establishes it.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome — see
[CONTRIBUTING.md](CONTRIBUTING.md). Governed by our
[Code of Conduct](CODE_OF_CONDUCT.md); security issues go through
[SECURITY.md](SECURITY.md), not public issues.

### Issuer-qualified principal identity

Verified identities use `oidc-v2:<base64url-no-padding(issuer)>:<pinned-subject-claim-value>`. The exact verified issuer is encoded, and each issuer pins a single immutable claim via `subject_claim` (`sub` by default, or `oid` for Microsoft Entra ID) with no fallback between `oid` and `sub`, so the two claims never collide inside one issuer namespace. `/subject_claim` is declared in `x-busbar-principal-domain-fields`, so changing it on an existing provider requires an explicit principal transition. Encoding only the issuer keeps URL separators out of self-serve subject paths while preserving existing invalid-subject refusals. Key rotation, token renewal, display-name changes and provider aliases do not change this identity.

This replaces the former `oidc:<oid-or-sub>` identity. Every OIDC actor changes, including actor-scoped idempotency/recovery records, synthetic governance keys and quota buckets, self-key bindings and personal groups, and privacy caller references. Historical audit/usage records retain their original identities. Before rollout, reconcile state only where the original issuer is known; ambiguous historical identities must not be automatically merged or aliased. Existing self-issued keys and their limits/revocations need explicit operator reconciliation so a newly named identity does not silently reset personal quota or bypass a prior revocation. Coordinate replacement of linked and dropped verifier instances and prior verdict caches. No fallback to the old actor namespace is provided.
