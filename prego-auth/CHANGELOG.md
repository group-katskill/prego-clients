# Changelog

All notable changes to `prego-auth` are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.10.0] - 2026-12-30

Version 1.10.0 (minor): the zbus security update. No API change.

### Security

- `Cargo.lock`: zbus 6.6.0 to 6.11.1 (the Secret Service store on Linux), for RUSTSEC-2026-0724 (a message with an
  unknown header field can cut the program off from D-Bus) and RUSTSEC-2026-0740 (one message can cut the program off
  from D-Bus or use up its memory). No code change.

## [1.9.0] - 2026-12-25

Version 1.9.0 (minor): a 30 s control timeout, the retry of reads after `503` with `Retry-After`, and new public
functions (see Added).

### Changed

- `http::TIMEOUT` (the total time of one control request) is 30 s, not 10 s. The registry can wait up to about
  14.5 s for a busy database before it answers `503` (registry 1.44.1). New `http::CONNECT_TIMEOUT` (10 s) for
  the connection of every client. Transfer clients keep their timeouts.
- `Http` sends a `GET` or `HEAD` again after `503` with a numeric `Retry-After` (at most 30 s, plus jitter), at
  most two times (`http::BUSY_RETRIES`), and writes one line on stderr before each wait. Other methods are never
  sent again by `Http`.
- `sts::send_with_retry` waits for `Retry-After` (at most 30 s) after a `503`, in place of 0.25 s and 1 s.
- An STS error in the shape of the api host (`error.code`, `error.message`, for example `d1_busy`) shows its
  code and message.

### Added

- `http::busy_retried`, `http::busy_wait`, `http::MAX_BUSY_WAIT`, `http::BUSY_RETRIES` and `Http::with_sleep`.

## [1.8.0] - 2026-12-17

Version 1.8.0 (minor) with `prego` 1.8.0. No change in `prego-auth`.

## [1.7.0] - 2026-12-15

Version 1.7.0 (minor): new public functions for the read timeout of the request that closes an upload
(see Added).

### Added

- `http::close_read_timeout(size)`: the read timeout of the request that closes an upload, max(120 s, 60 s + 40 s
  per GiB). From registry 1.40.1 the server checks the sha256 of the whole upload in that request (about 27 s per
  GiB), so a 5 GiB close can answer after more than 120 s.
- `Http::send_with_read_timeout`: like `Http::send`, with a read timeout for this one request.

## [1.6.2] - 2026-12-14

Version 1.6.2 (patch): session storage on the keyring 4 crates (see Changed).

### Changed

- Session storage (feature `session`) does not use `keyring` 3.6 now. This removes zbus 4 and its
  RUSTSEC-2026-0370, -0371 and -0372 (unmaintained crates).
  - macOS Keychain, Windows Credential Manager and the Linux kernel keyring: the keyring 4 crates (`keyring-core`
    1.1 with `apple-native-keyring-store`, `windows-native-keyring-store` and `linux-keyutils-keyring-store`).
  - Secret Service: a store in this crate, on `secret-service` 6 (zbus 6). The keyring 4 Secret Service store crate
    still uses zbus 5, which has the same advisories.
  - The entry names do not change, so a login session saved by an earlier release is still found: macOS Keychain
    (service `prego`), Windows Credential Manager (target `<key>.prego`, UTF-16), Secret Service (attributes
    `service` and `username`) and the kernel keyring (`keyring-rs:<key>@prego`). The order on Linux does not
    change: Secret Service first, then the kernel keyring.
  - Secret Service: if two items match one key, a read is an error that tells you to log out (keyring 3 gave an
    "ambiguous" error too). A delete (`prego logout`) now removes all matching items.

## [1.6.1] - 2026-12-06

Version 1.6.1 (patch). No change in the library code.

### Added

- A Windows-only test: a real Windows Credential Manager entry is written, read and deleted, and a value of
  more than 1280 characters is refused (2560 bytes of UTF-16).

## [1.6.0] - 2026-12-02

Version 1.6.0 (minor).

### Added

- Admin sessions (ADR-0064 section 4.2 P1, registry 1.36.0): `session::start_admin`, `wait_for_admin_approval`,
  `admin_mcp_token` (a stored admin MCP session token while it is fresh, else a refresh with
  `audience=prego-admin-mcp`, under the refresh lock), `admin_status`, `admin_logout` and `admin_session_key`.
  The admin session has its own storage keys (`admin-session:` and `admin-token:`), next to the package session.
  `has_session` counts only the package session, so an admin session never gives a registry token.
  `SessionInfo.admin_access` is `read` or `write` for an admin session.

### Changed

- `wait_for_approval` returns `Approved { info, warning }` (was `SessionInfo`). An older session of the same kind on
  this computer is ended at the STS (`/revoke`, best effort) after the new one is stored, and its cached tokens are
  deleted; `warning` is set when the STS does not confirm the end.

## [1.5.0] - 2026-12-01

Version 1.5.0 with `prego` 1.5.0 (`prego build`).

## [1.4.0] - 2026-11-30

Version 1.4.0 with `prego` 1.4.0 (`prego verify`, `prego apispec`).

### Added

- `testing::MockServer::start_with` (test support only, not a public API): makes the responses from the base URL
  of the server, for answers that hold absolute URLs on it (npm packuments, Python indexes, the cargo `dl`).

### Tests

- `testing::TempDir` (test support only, not a public API): a temp directory that is zeroed and removed when it
  is dropped, also after a panic. The unit tests use it, so `prego-auth-http-*`, `prego-auth-test-*`,
  `prego-lock-test-*` and `prego-marker-*` no longer stay in the system temp directory.

## [1.3.0] - 2026-11-25

Version 1.3.0 with `prego` 1.3.0 (`prego keys`, `prego a2a`).

### Added

- `Access::request_for(publish, namespaces)` (minor): one access item for each namespace of a device request,
  with the slug check `check_namespace` (the server rule `^[a-z][a-z0-9-]{1,38}[a-z0-9]$`) and the limit
  `MAX_ACCESS_ITEMS` (10). `Access::request(publish)` is unchanged (namespace `default`).

### Changed

- Docs: the OCI realm in a registry challenge is on the api name of the control host from registry 1.27.1
  (`check_challenge_realm`, `config.rs`); `check_challenge_realm` accepts either name, as before. The realm tests
  use the api name, and the alias tests stay.

## [1.2.0] - 2026-11-20

### Changed

- Release 1.2.0 with `prego` 1.2.0 (`prego sqlite`). No change in `prego-auth`.

## [1.1.1] - 2026-11-20

### Changed

- Release 1.1.1 with `prego` 1.1.1 (the `go.mod` limit). No change in `prego-auth`.

## [1.1.0] - 2026-11-20

### Changed

- Release 1.1.0 with `prego` 1.1.0 (Context). No change in `prego-auth`.

## [1.0.0] - 2026-11-20

This release replaces 0.12.0, which was never tagged. The Rust API of `prego-auth` serves the Prego tools and is not covered by the 1.x stability promise (README section "Stability").

### Changed

- Release 1.0.0 with `prego` 1.0.0 (Snippets). The test-only mock server (`test-support` feature) serves byte
  bodies (`MockResponse::bytes`) and keeps the request body as bytes (`MockRequest::raw`). No change in the
  public API.

## [0.11.0] - 2026-11-17

### Changed

- The default STS URL is `https://api.prego.k8skill.com/v1/sts/token`, on the control host `api.prego.k8skill.com`
  (ADR-0054). sts.prego.k8skill.com is an alias and keeps working: an STS URL that you set (argument,
  `PREGO_STS_URL` or `sts_url` in the settings file) is used as it is.
- `oci::check_challenge_realm` accepts the realm on either name of the control host (api or sts, and the
  staging pair). The registry gives the realm on the sts name. Other hosts are still refused.
- Stored sessions and cached tokens use the sts name in their keys for both names, so a `prego login` session
  stays valid after the upgrade.

## [0.10.0] - 2026-11-14

### Added

- `Http::get_to`: a `GET` that streams a `200` body into a writer, with a size limit (for `prego adapter get`).

### Changed

- Release 0.10.0: `Http::get_to` for `prego` 0.10.0.

## [0.9.0] - 2026-11-08

### Added

- `python` module: the Python packages host (`PREGO_PYPI_HOST`, `pypi_host`, default `pypi.prego.k8skill.com`),
  the base, index and upload URLs of a namespace, and the Prego host check. `FileConfig::pypi_host`.

### Changed

- Release 0.9.0: the `python` module for `prego` 0.9.0.

## [0.8.0] - 2026-11-08

### Changed

- Release 0.8.0: version only, no code change.

## [0.7.0] - 2026-11-07

### Changed

- Release 0.7.0: the device session of `prego login`, for registry 1.5.2.

### Added

- `session::registry_token_for_docker`: a session registry token with at least half of its lifetime left, for
  the Docker helper (the token realm caps its token at the expiry of the helper's secret). A `401
  invalid_grant` on a session refresh (an ended trial) keeps the session; only a `400 invalid_grant` deletes it.
- A `429` stop of the tenant (usage limit, or the reads of a trial) during `prego login` or a session refresh
  gives "usage limit reached: <STS text>. Try again after the reset or ask the owner".
- `session` module (feature `session`, on by default): the device login of `prego login` (RFC 8628) at
  `<sts>/v1/sts/device/e/<edge code>/start` and `.../token`, the session refresh (`grant_type=refresh_token` at
  the edge code token URL, a new refresh token on every use) and `.../revoke`. The new refresh token is stored
  before the registry token is used. A refresh runs under an exclusive lock (the lock file holds no secret),
  and the registry tokens are kept with the session, so parallel helper processes do not use the same refresh
  token.
- Secure storage only, never a plain file: macOS Keychain, Windows Credential Manager, Secret Service on a
  Linux desktop, else the kernel keyring of the user session (lost at reboot). On Linux, a write that the
  Secret Service refuses (a locked collection) goes to the kernel keyring. The file
  `prego/session-stores.json` in the settings directory records which store holds each entry (key hashes and
  store names only, no secret); reads use only that store, so an old value is never read. Without secure storage,
  `prego login` stops and points to `PREGO_API_KEY` or a workload identity.
- `SourceKind::Device` (`--source device`): the login session, used in `auto` mode only when no workload
  identity and no `PREGO_API_KEY` is set. `sts::exchange` and the OCI realm call use it; the realm gets a
  registry token from the session as the Basic password. `sources::env_source`.
- `Http::post_json`.

## [0.6.0] - 2026-11-06

### Changed

- Release 0.6.0 (GitHub Latest) for the registry 1.4.0 production cut-over: the code of 0.6.0-rc.1 and one
  message change.
- The refusal of a challenge realm without the edge code also says "Check the repository name, or try again
  later" (the registry sends that realm for an unknown tenant or a rate limit).

## [0.6.0-rc.1] - 2026-11-05

### Changed

- Pre-release 0.6.0-rc.1 (GitHub pre-release, not Latest; not on crates.io) with the edge code token URLs:
  registry tokens at `/v1/sts/token/e/<edge code>` and the OCI realm at `/v1/oci/token/e/<edge code>`.
- Registry tokens come from the edge code URL `<sts_url>/e/<edge code>` (`Config::token_url`), and the OCI
  realm is `/v1/oci/token/e/<edge code>`. The STS refuses registry tokens on the URL without the code from
  registry 1.4.0. Admin tokens stay on `sts_url`.
- `oci::check_challenge_realm`: the realm from a repository's `401` challenge must be on the STS host with the
  path `/v1/oci/token/e/<edge code>` and a valid code. The code can be another tenant's (a grant from that
  tenant), so it is not compared with the configured one. `RealmTokens::new` takes the
  realm URL, and `realm_token_at` gets a token at a given realm.

### Added

- `Config::edge_code` from `--edge-code`, `PREGO_EDGE_CODE` or the settings key `edge_code`, checked with
  `check_edge_code` (`^[a-hjkmnop-z2-9]{4}$`). `sts_url` can also be the console's token URL
  (`.../v1/sts/token/e/<code>`); two different codes are an error.
- `npm` module: `npm_host` (`PREGO_NPM_HOST`, then `npm_host` in the settings file, then
  `npm.prego.k8skill.com`), `registry_url` and `TOKEN_VAR`.
- Settings file key `npm_host`.

## [0.5.1] - 2026-11-05

### Changed

- Rebuild of 0.5.0 in the new public repository `group-katskill/prego-clients` (fresh history, signed commits).
  No code change.

## [0.5.0] - 2026-11-04

### Added

- `RegistryToken::lifetime`, `RegistryToken::new`, `margin`, `fresh_until` and `is_fresh`, and
  `sts::cache_margin`: the cache margin is `min(60 s, lifetime / 4)`.
- `sts::exchange` and `TokenClient::registry_token_for` take an optional `resource` (the registry base URL).
  If the STS answers `400 invalid_target`, the exchange asks once more without it.
- `sts::resource_base`: the base URL `<scheme>://<host>/t/<tenant>/<namespace>` of a registry URL.
- `sts::send_rate_limited`: after a `429` from the STS, wait for `Retry-After` (at most 60 s, plus up to
  500 ms of jitter) and try again, at most two times. Then `Error::RateLimited`, which names the tenant's
  budget.
- `http::Response::retry_after`. `testing::MockResponse::with_header`.

### Changed

- **Breaking:** the token expiry is the local time of the request plus `expires_in` (the token lifetime),
  never the `exp` claim, so a wrong local clock does not matter. Without `expires_in`: `exp - iat` from the
  token. With both: the shorter one. `sts::exchange` has a new `resource` argument.
- OCI realm tokens: no `expires_in` means 60 s, and less than 60 s counts as 60 s (the distribution token
  spec). `oci::RealmTokens` uses a token again until its expiry minus the margin (was 30 s before `exp`).
  `oci::REUSE_MARGIN_SECONDS` is replaced by `oci::MIN_REALM_LIFETIME_SECONDS`.
- Version 0.5.0. All crates in this workspace have the same version.

## [0.4.0] - 2026-11-04

### Added

- `go::go_hosts` and `go::DEFAULT_GO_HOST`: the Go hosts from `PREGO_GO_HOSTS`, `go_hosts` and the default.
- Settings file keys `go_hosts` and `go_prefixes`.

### Changed

- Version 0.4.0. All crates in this workspace have the same version.

## [0.3.0] - 2026-11-04

### Added

- `http::Http::send`: one request with headers and a body (`http::Body`: empty, bytes, or a reader that is
  streamed with `Content-Length`). It returns the status, headers and body (`http::FullResponse`).
- `http::Http::for_transfers`: a client for large uploads, with no total time limit and a 120 s limit for each
  socket read or write.
- `oci::RealmTokens`: gets registry tokens from the OCI realm and keeps one token for each set of scopes. It
  uses the token again until 30 seconds before it expires. It sends at most 60 realm requests per minute
  (`oci::MAX_REALM_REQUESTS_PER_MINUTE`, the realm limit for each IP address), and waits when it must.
- `oci::Pacer`: the sliding one-minute window that `RealmTokens` uses.

### Changed

- Version 0.3.0. All crates in this workspace have the same version.

## [0.2.0] - 2026-11-03

### Added

- Settings file `prego/config.toml` (`FileConfig`), shared by all Prego client tools. Location:
  `$XDG_CONFIG_HOME/prego/config.toml`, else `$HOME/.config/prego/config.toml`. Keys: `tenant`, `sts_url`,
  `audience`, `source`, `oci_hosts`. A missing file is not an error. A bad file, an unknown key, or a key that
  looks like a secret (`api_key`, `token`, ...) is an error.
- `Config::from_parts`, for a settings file that is already loaded.
- Module `oci`: the Prego OCI hosts (`oci_hosts`, `normalize_host`) and the Docker token realm
  (`realm_url`, `realm_token`) with HTTP Basic auth.
- `Http::get_with_basic` and `jwt::unverified_claims`.

### Changed

- `Config::from_args` uses the settings file as the last fallback, after arguments and `PREGO_*` variables.
- Version 0.2.0. New dependency: `toml`.

## [0.1.2] - 2026-11-02

### Changed

- Product name: Prego by Katskill. The crate description and the help text use the new name. Domains,
  crate names and the protocol URNs do not change.

## [0.1.1] - 2026-11-02

### Changed

- License is Apache-2.0 only (license change). Version 0.1.0 stays available under `MIT OR Apache-2.0`.
  The package holds `LICENSE` (the Apache-2.0 text, was `LICENSE-APACHE`) and a new `NOTICE` file;
  `LICENSE-MIT` is removed.

## [0.1.0] - 2026-11-02

### Changed

- Package metadata: `repository` (GitHub) and `homepage` (clients.prego.k8skill.com).

### Added

- Six identity sources in `auto` order: `spiffe` (Workload API, feature `spiffe`), `svid-file`, `gitlab`,
  `github`, `token-file`, `api-key`.
- `Config::from_args` with environment fallbacks (`PREGO_TENANT`, `PREGO_STS_URL`, `PREGO_AUDIENCE`,
  `PREGO_SOURCE`).
- STS token exchange: form POST, 10 s timeout, 2 retries on network errors and `5xx` (250 ms, 1 s), no redirects.
- `invalid_grant` maps to a clear message that names the tenant.
- `TokenClient`: finds the subject token and does the exchange. It keeps no token cache.
- Optional `PREGO_CA_FILE`: a PEM CA bundle that is trusted in addition to the Mozilla roots, for on-prem
  TLS proxies.
- A source error names the source and suggests `--source <name>` (auto mode fails closed).
- The crate package holds `LICENSE-MIT` and `LICENSE-APACHE`.

### Security

- Token values are held in `Secret`, which hides the value in `Debug`. No error holds a token value.
- The STS URL must use `https`; plain `http` is accepted only for loopback hosts.
- TLS certificate checks are always on. There is no switch to turn them off.

### Removed

- The in-memory token cache and its switch `--no-cache` / `PREGO_NO_CACHE`.
