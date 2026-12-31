# Changelog

Repository-level changes (docs, licenses, CI). Each crate has its own `CHANGELOG.md`.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.10.0] - 2026-12-30

Version 1.10.0 (minor): OpenTofu and Terraform modules (ADR-0076, registry 1.46.0) and
`prego verify build --label`. crates.io stays at 1.8.0.

- Version 1.10.0 in all five crates, `Cargo.lock`, the README, the site, the consumer quickstart and the module
  docs. The crates.io lines still say 1.8.0: a publish of 1.10.0 needs its own go.

### Added

- OpenTofu and Terraform modules (ADR-0076; registry 1.46.0): the new crate
  `terraform-credentials-prego` in the workspace, `artifact-types/tfmodules/` (README, quickstart, a GitHub publish
  job and a GitLab `tofu init` job), a README section, rows in the type tables and a site card.
- Release: `terraform-credentials-prego` in the Linux archives, its own archive and its SBOM. `install.sh` installs
  it, and skips it with a note for an older release that does not have it (`--version`).
- `prego verify build:... --label <label>` in the README and in the Build artifacts quickstart (new section
  "Verify a build", with the publish and promote attestations and the exit codes).

## [1.9.0] - 2026-12-25

Version 1.9.0 (minor): `prego build show`, and the clients wait for a busy registry database (`503` with
`Retry-After`, registry 1.44.1). crates.io stays at 1.8.0.

### Added

- `prego build show` in the README, the Build artifacts quickstart ("Check a build without a download", with the exit
  codes and a release job that skips a push that is already there) and the site Guides card.
- README: "When the registry database is busy": the timeouts, which requests the clients try again after `503` with
  `Retry-After`, and which they do not. PROTOCOL.md section 6: 30 s per request, 10 s to connect, and the wait for
  `Retry-After` after a `503`.

### Changed

- Version 1.9.0 in all four crates, `Cargo.lock`, the README, the site and the consumer quickstart. The crates.io
  lines still say 1.8.0: a publish of 1.9.0 needs its own go.
- crates.io: all five crates (`prego-auth`, `cargo-credential-prego`, `docker-credential-prego`, `prego` and the
  alias `prego-cli`) are published at 1.8.0. The README, the consumer quickstart and the website say 1.8.0.

### Fixed

- README: remove the docs.rs badge of `cargo-credential-prego`. The crate has no library target, so docs.rs
  cannot build it and the badge showed "docs: failing".

## [1.8.0] - 2026-12-17

Version 1.8.0 (minor): SBOMs and vulnerability reports (ADR-0071), released together with the registry and the
console. crates.io stays at 1.6.0.

### Changed

- Version 1.8.0 in all four crates, `Cargo.lock`, the README, the site and the consumer quickstart.

### Added

- SBOMs and Vulnerability reports (ADR-0071): `artifact-types/sbom/` and `artifact-types/vuln-report/` with a README
  that cites the standards (CycloneDX ECMA-424, SPDX ISO/IEC 5962:2021, CVE, OSV, OpenVEX, CSAF 2.0), a quickstart,
  Syft, Grype, Trivy, OSV-Scanner and OpenVEX example files, and a GitHub Actions example. The type rows follow Build
  artifacts in the README, `artifact-types/README.md` and the site (table, menu and Guides cards).
- SBOMs quickstart: "Attach an SBOM to an image (OCI referrer)" for `prego sbom push --oci`, and `--name` in the
  component search is an exact name (api.md 1.20.8).
- SBOMs quickstart: a "Limits" table with the confirmed ADR-0071 limits (api.md 1.20.11): component index rows per
  tenant Trial 50,000, Indie 25,000, Org 200,000, Publisher 500,000.

## [1.7.0] - 2026-12-15

Version 1.7.0 (minor): large blob pushes (the close of an upload waits for the registry sha256 check), and
`prego-auth` 1.7.0 with new public functions. crates.io stays at 1.6.0.

### Changed

- Version 1.7.0 in all four crates, `Cargo.lock`, the README, the site and the consumer quickstart.

### Added

- Site, Guides: quickstart cards for Python, Context, SQLite snapshots, API specs and Build artifacts. The cards now
  follow the type order of the "Supported artifact types" table. The README, `artifact-types/README.md` and the site
  type table and menu already listed all the types (Build artifacts from 1.5.0) in the same order.

## [1.6.2] - 2026-12-14

Version 1.6.2 (patch): the ADR-0068 advisory gate and release SBOMs, and the `prego-auth` session store on the
keyring 4 crates. crates.io stays at 1.6.0.

### Removed

- `deny.toml`: the exceptions for RUSTSEC-2026-0370, RUSTSEC-2026-0371 and RUSTSEC-2026-0372. `prego-auth` moved
  from `keyring` 3.6 to the keyring 4 crates and its own Secret Service store on `secret-service` 6 (zbus 6.6), so
  these advisories do not apply now.
  `ignore` is empty, so no expiry date check is necessary.

### Added

- CI step "Real session stores": the ignored `real_store_round_trip` test of `prego-auth` runs against GNOME Keyring
  (Secret Service, in a private D-Bus session) and against the kernel keyring. Each run must name its store.

- ADR-0068 advisory gate: CI job `cargo deny advisories` runs `cargo deny --locked check advisories` (cargo-deny
  0.22.3, SHA-256 checked) on each pull request and on `main`. `deny.toml`: every advisory of every severity fails,
  unmaintained and yanked crates too. No exceptions; an exception needs the operator's approval and expires in 90 days
  or less. `Cargo.lock`: serde_json 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659), url 2.5.9
  (RUSTSEC-2026-0592), form_urlencoded 1.2.3, and serde, serde_core and serde_derive 1.0.230 (1.0.229 is yanked).
- ADR-0068 release SBOM: the release workflow makes a CycloneDX 1.5 JSON SBOM (cargo-cyclonedx 0.5.10, SHA-256
  checked) for each released crate and target, with a `.sha256` file. `SHA256SUMS` lists the SBOMs, so the cosign
  signature covers them. The `SHA256SUMS` step uses `nullglob` now. README and site: how to verify an SBOM.
- `deny.toml`: exceptions for RUSTSEC-2026-0370, RUSTSEC-2026-0371 and RUSTSEC-2026-0372 (unmaintained zvariant,
  zbus_names and zvariant_derive, via zbus 4.4, secret-service 4.0 and keyring 3.6.3; no 3.x fix). Approved by the
  operator 2026-12-13. They expire 2027-03-13; the move to keyring 4.x removes them.
- `mcp/README.md`: the OAuth connect steps for the tenant admin MCP (MCP 1.3.0, registry 1.39.0): Claude (claude.ai
  and Claude Desktop), Claude Code and other MCP clients, the consent page, the connection rules and limits, and the
  OAuth facts for app builders. A note says that OAuth app connections are not open yet on the Prego service.
  README: one line on the OAuth connect.

### Changed

- Release 1.6.2: the crate versions and `Cargo.lock` move to 1.6.2. README, site and consumer quickstart name 1.6.2
  for the release download, the signature check and the first release with SBOMs.
- `mcp/tools.json`: the tenant admin MCP 1.3.0 catalog (registry 1.39.0), 82 tools (was 1.1.0, 28 tools). The file
  is a copy of the registry's generated `mcp/tools.json` (`mcp:catalog --check` passes on monorepo main 55818dc).
  New: the phase 2 tools, the field `people_only` on every tool, and more `delete_impact_get` collections.
  `mcp/README.md`: the server line, the `vars:write` scope, the plan gating, `people_only` and the two new `confirm`
  tools. README: the tool count.

## [1.6.1] - 2026-12-06

Version 1.6.1 (patch): `cargo-credential-prego` for x86_64 Windows in the GitHub release. No change in
the Linux binaries.

### Added

- Release: `cargo-credential-prego-x86_64-pc-windows-msvc.zip` (with a `.sha256` file and a line in `SHA256SUMS`),
  built on a GitHub-hosted Windows runner with the C runtime linked in. `docker-credential-prego` and `prego` stay
  Linux only. CI: a Windows job runs clippy and the tests of `prego-auth` and `cargo-credential-prego`, with a
  Windows Credential Manager round trip, and the release build. README and site: Windows install notes.
  The Windows jobs set `core.longpaths` before checkout (some test vector paths are longer than 260 characters),
  and the helper's protocol tests keep `SystemRoot` on Windows (Winsock needs it).
  A one-time CI check showed that `prego` and `docker-credential-prego` also compile on Windows (one `unused_mut`
  warning in `prego/src/sqlite/db.rs`). They are not built or tested on Windows.
- `.github/workflows/pypi.yml`: publishes `keyrings.prego` to pypi.org with PyPI trusted publishing (OIDC) on a tag
  `keyrings-prego-vX.Y.Z`. Only the publish job has `id-token: write`, in the GitHub environment `pypi`. No API
  token.

### Changed

- The crate versions and `Cargo.lock` move to 1.6.1; README, site and consumer quickstart name 1.6.1 for the
  release download and the signature check. crates.io stays at 1.6.0.
- README and Python quickstart: `keyrings.prego` is on pypi.org (`pip install keyrings.prego`). They said it was
  not on pypi.org yet.

### Fixed

- README, site and consumer quickstart: crates.io has all five crates at 1.6.0 (they said 1.3.0). Versions 1.4.0
  and 1.5.0 are only on the GitHub releases.

## [1.6.0] - 2026-12-02

Version 1.6.0 with `prego` 1.6.0: `prego login --admin` and `prego mcp-header` for the tenant admin MCP
1.1.0 (ADR-0064 phase 1b), and the `mcp/` folder.

### Added

- `mcp/`: tenant admin MCP 1.1.0 (registry 1.36.0). The README tells people how to connect with
  `prego login --admin` and `prego mcp-header` (with a Claude Code `headersHelper`) and gives the session rules.
  `tools.json` is the 1.1.0 file of the registry (`caller_get` shows a person's member, role and access). The README
  "Admin MCP" section and the command list name the new commands.
- `mcp/`: the tenant admin MCP 1.0.0 (registry 1.34.0, ADR-0064 phase 1a). The README (endpoint, the admin token
  from the STS, the rules), `tools.json` (28 tools, the same file as the registry makes), two agent skills
  (`onboard-gitlab-ci-job`, `grant-read-on-namespace`) and their example calls with fake IDs. The README section
  "Admin MCP (coming)" is now "Admin MCP" with a link to `mcp/`.

### Fixed

- Site, README and consumer quickstart: the install text names version 1.6.0, and the cosign example uses the tag
  `prego-clients-v1.6.0`. crates.io stays at 1.3.0 until the crates.io publish.

## [1.5.0] - 2026-12-01

Version 1.5.0 with `prego` 1.5.0: `prego build` push, get, list and promote for build artifacts (ADR-0066), and
`prego verify` for builds.

### Added

- `artifact-types/build/`: Build artifacts, ADR-0066. The README, the quickstart (push, get, list, promote, the
  expiry and the errors), and CI examples: a GitHub Actions release job and a GitLab release job that push the
  release files promoted with the tag and a link to the forge release, and a GitLab job that pushes test reports
  that expire after 7 days. The type tables of the README, `artifact-types/README.md` and the site, and the site's
  Artifacts menu, list it. The README has a "Build artifacts" section.
- README: "Admin MCP (coming)", a short note on the tenant admin MCP planned for registry 1.34.0.

### Fixed

- Site, README and consumer quickstart: the install text names version 1.5.0, and the cosign example uses the tag
  `prego-clients-v1.5.0`. crates.io stays at 1.3.0 until the crates.io publish.
- The CI and tool examples pin prego-clients 1.4.0 (GitHub Actions, GitLab, A2A, Ansible, OpenTofu and the
  frontline publish guide, with the SHA-256 sum of the 1.4.0 archive). The OpenTofu example and the frontline guide
  name only the Linux x86_64 release target.
- README and site: the heading "Not in 1.0.0" is now "Not in the registry".
- The build CI examples pin prego-clients 1.5.0 and the API spec CI examples pin 1.4.0. They check the SHA-256 sum
  of the archive and no longer install from `releases/latest`.
- Test vector READMEs, code comments and the `prego` changelog name "the registry tests", not internal team names.

## [1.4.0] - 2026-11-30

Version 1.4.0 with `prego` 1.4.0: `prego verify` (ADR-0065) and `prego apispec` publish, get and diff for
OpenAPI and GraphQL (ADR-0067).

### Added

- README: "Verify where a version came from" (`prego verify`, ADR-0065), and the command in the CLI list.
- `artifact-types/apispec/`: API specs (OpenAPI, GraphQL), ADR-0067 with Amendment 1. The README, the quickstart
  (publish, get, diff, a GraphQL section, the checks and the errors), a sample OpenAPI 3.1 document, a sample GraphQL
  schema (`examples/payments.graphql`), and CI jobs for GitHub Actions and GitLab that publish the document of a
  release tag. The type tables of the README, `artifact-types/README.md` and the site, and the site's Artifacts menu,
  list it. The README has an "API specs (OpenAPI, GraphQL)" section.
- `artifact-types/crates/` and `artifact-types/npm/` READMEs: a "Stop dependency confusion" section. Crates: the
  registry on every private dependency, cargo-deny `[sources]`, a `cargo metadata | jq` source check in CI, a clear
  prefix, and no placeholder crates on crates.io. npm: the scope line in `.npmrc` and the free npmjs.com organization
  for each scope.
- `artifact-types/snippets/examples/`: two runbooks to share as snippets, an Ansible playbook (`ansible-deploy-web/`,
  with a role, an inventory example and a check run first) and a Python runbook (`python-rotate-logs/`, pinned
  requirements, a virtual environment, a dry run first). Each has the recommended `runbook.yaml` (`kind`,
  `entrypoint`, `inputs`), which Prego does not check. Prego has no runbook type (the operator's decision,
  2026-11-26).

### Fixed

- Site, README and consumer quickstart: the install text names version 1.3.0 (it said 0.10.0), the cosign example
  uses the tag `prego-clients-v1.3.0`, and the binary download example uses `x86_64-unknown-linux-musl`, the only
  release target (it named `aarch64-apple-darwin`, which 1.3.0 does not have).
- Site, README and consumer quickstart: the install text names version 1.4.0 (the README said 0.4.0 and 0.7.0 in
  two examples), and the cosign example uses the tag `prego-clients-v1.4.0`.
- crates.io stays at 1.3.0 until the crates.io publish.

## [1.3.0] - 2026-11-25

### Added

- Site: the top navigation has 7 entries, not 17: Install, Log in, an Artifacts menu, Identity sources, Guides,
  Docs, Security. The Artifacts menu lists All types and the 12 types (a section of the page, or the
  `artifact-types/` folder of a type that has no section). It is a `details` disclosure, so it works without
  JavaScript; `site/nav.js` adds Escape (the focus goes back to the menu button), outside click and focus-out.
  On narrow screens the navigation is a second row that wraps (before, it was hidden), and jump links land below
  the sticky header. Safety rules is a card under Guides. The footer navigation does not change.
- The supported artifact types tables (`README.md`, `artifact-types/README.md`, the site) use the order of the Artifacts
  menu: Crates, Containers and OCI, Go modules, npm, Python, Release Variables, Snippets, Adapters, Context, SQLite
  snapshots, Keys and Certificates, A2A Agent Cards.
- PREGO-43 (registry 1.30.0): SPIFFE machine identity (`SPIFFE_ENDPOINT_SOCKET`, `PREGO_SVID_FILE`) is also on the
  Org plan. Every SPIFFE plan line now says "the Org or Publisher plan (or a Trial)"; Indie and Consumer do not have
  it; OIDC stays on every plan. `README.md`, `PROTOCOL.md` section 5, `docs/openapi.yaml` (description text only),
  `docs/ci.md`, `docs/consumer-quickstart.md`, `docs/frontline-ci-publish.md`, the crate READMEs of
  `cargo-credential-prego` and `docker-credential-prego`, `artifact-types/*/quickstart.md` and `site/index.html`.
- The vector READMEs of `signing/` and `a2a/` follow the monorepo (d34ef55): default values are removed inside each
  message value of a map, and `kid_not_thumbprint` may be reported as `key_not_found`. The vector data does not change,
  and `prego` already follows both rules.
- The shared ADR-0061 and ADR-0062 test vectors (`prego/tests/vectors/{signing,keys,a2a}/`), copied as data with
  their READMEs from the Prego monorepo (branch `vectors/keys-a2a`); the generator scripts are not copied. NOTICE
  names the pinned A2A v1.0.1 proto and schema in `prego/tests/vectors/a2a/schema/` (Apache-2.0, test data only).
- All crates move to version 1.3.0 (`prego keys`, `prego a2a`).
- Docs: `artifact-types/` with the supported artifact types and the plans that include them, one folder per type.
  The per-type quickstarts moved there (`docs/*-quickstart.md`, `docs/context.md`, `docs/snippets.md`,
  `docs/sqlite.md`, `docs/release-variables.md`); each old path keeps a one-line pointer file. The SPIFFE plan lines
  of PREGO-35 moved with them. New Keys and Certificates and A2A Agent Cards quickstarts and examples; README and
  site sections.

### Changed

- Releases build Linux x86_64 binaries only, for now (the operator, 2026-11-25). Linux arm64 and macOS binaries
  come after the 2.0 release; until then, use `cargo install`. The macOS CI job is off. `install.sh` stops on arm64
  and macOS with that message. Earlier releases keep their arm64 and macOS binaries.
- PREGO-35: SPIFFE machine identity (`SPIFFE_ENDPOINT_SOCKET`, `PREGO_SVID_FILE`) needs the Publisher plan
  (or a Trial). Indie, Org and Consumer do not have it; OIDC stays on every plan. `README.md`, `PROTOCOL.md`
  section 5, `cargo-credential-prego/README.md`, `docker-credential-prego/README.md`, `docs/snippets.md`,
  `docs/consumer-quickstart.md`, `docs/frontline-ci-publish.md`, `docs/ci.md`, `docs/adapters-quickstart.md`,
  `docs/context.md`, `docs/sqlite.md`, `docs/release-variables.md`, `site/index.html`, and the description text
  of `docs/openapi.yaml` (no schema change).
- Docs follow ADR-0056 Amendment 1 (plan limits 1.1.0): Indie has Python and no Context (`docs/context.md`, the
  Python quickstart error table); a delete can be restored for the restore period of the plan (Indie 3, Org 30,
  Publisher 90, Trial 3 days) and an owner can "Remove now" (`docs/npm-quickstart.md`, PROTOCOL.md 1.15.1
  section 16.1); access audit events are kept for the plan's retention (Indie 90, Org 180, Publisher 370, Trial and
  Consumer 400 days) and the Release Variables set purge is owner only (`docs/openapi.yaml` 1.7.0).
- `docs/openapi.yaml` 1.7.0: the owner-only route `POST /v1/admin/tenants/{tenant}/pending/{id}/remove-now`
  (`confirm`, the `200` answer `RemoveNowResult`, the kinds by ID prefix, the errors `400`, `403`, `404` and `409`),
  and the `id` and `size_bytes` of pending-deletion list rows.
- Docs name the control host `api.prego.k8skill.com` (ADR-0054) in every example: the OCI token realm in the
  README, `docs/oci-quickstart.md` and PROTOCOL.md 1.15.2 section 7 is on the api name from registry 1.27.1, and
  `docs/openapi.yaml` 1.7.1 lists one server. sts.prego.k8skill.com is an alias and keeps working. prego and
  docker-credential-prego accept a realm on either name since 0.11.0; the token `iss` claim is unchanged.
- Sizes in the docs are in binary units (KiB, MiB, GiB): PROTOCOL.md section 16 drops the byte count of the
  64 MiB frame, and `docs/openapi.yaml` gives the 8192-character token limit as 8 KiB.

## [1.2.0] - 2026-11-20

### Changed

- Release 1.2.0: `prego sqlite` (SQLite snapshots), no longer preview after the staging test of registry 1.26.0
  passed. All crates are at 1.2.0.

### Added

- SQLite snapshots (ADR-0059, `prego sqlite`): `docs/sqlite.md`, a README section "Share a SQLite
  database" with a CI example and a fleet example, and PROTOCOL.md 1.15.0 section 16 (routes, frames, snapshot
  hash, client behavior, exit codes). README Stability: exit code 5.
- `NOTICE`: SQLite, public domain, compiled into the `prego` binary.
- `prego/tests/vectors/sqlite/`: the shared SQLite snapshot vectors from the registry, copied as data.
- "Supported types": a table of the ten Prego types (Crates, Go modules, npm, Python, Containers and OCI artifacts,
  Adapters, Release Variables, Snippets, Context and SQLite snapshots), each with one line, a link to its section
  and a link to its page on docs.prego.k8skill.com, near the top of the README and of the website (with a "Types"
  link in the website navigation). The wording is that of the docs site's types page.

## [1.1.1] - 2026-11-20

### Changed

- Release 1.1.1: `prego go publish` refuses a `go.mod` larger than 64 KiB, the registry limit (it took up to
  1 MiB). All crates are at 1.1.1.

### Added

- Links to the docs site https://docs.prego.k8skill.com (sign in with a Prego account): a "Full documentation"
  section in the README, a last line in each quickstart and in `docs/release-variables.md`, `docs/snippets.md` and
  `docs/context.md` that links to the matching page (crates, go, npm, python, oci, adapters, release-variables,
  snippets, context), and a "Docs" link in the website's top and footer navigation and the Guides section.

### Fixed

- `docs/go-quickstart.md` and PROTOCOL.md section 9: `go.mod` is at most 64 KiB (the registry limit), not 1 MiB.

## [1.1.0] - 2026-11-20

### Added

- Context (ADR-0058, `prego context`): `docs/context.md`, a README section "Save context before compaction"
  with a hook example, and PROTOCOL.md 1.14.0 section 15 (routes, content rules, checkpoint hash, client
  redaction, exit codes).
- `prego/tests/vectors/secrets/`: the shared secret-shape vectors from the registry, copied as data.

### Changed

- Release 1.1.0: `prego context`, stable after the staging e2e passed (registry 1.25.0). The README Stability
  section lists exit code 4 (a refused context save).

## [1.0.0] - 2026-11-20

This release replaces 0.12.0, which was never tagged, and is the first stable release, for paying users. From 1.0.0 the commands, flags, exit codes, config file locations, the credential-provider protocols and PROTOCOL.md keep working within 1.x (README section "Stability").

### Added

- Snippets (ADR-0057, registry 1.24.0, `prego snippet`): `docs/snippets.md`, a README section, PROTOCOL.md
  1.13.0 section 14 (routes, content rules, version hash, fixed tar form, client behavior), the `#snippets`
  section, a nav link and a guide card on the website.
- `prego/tests/vectors/snippets/`: the shared Snippets hash vectors from the registry, copied as data.
- A "Stability" section in the README and in PROTOCOL.md (1.13.0): what does not break within 1.x, what is not covered, and the preview features.

### Changed

- Release 1.0.0: `prego snippet`, and the stability promise (README and PROTOCOL.md section "Stability"). `prego adapter` is marked preview.
- The brand is spelled KatSkill: "Prego by KatSkill" and "KatSkill LLC" in `LICENSE`, `NOTICE`, the READMEs,
  `docs/openapi.yaml`, the website, the Cargo.toml `authors` and `description` fields, the help text of `prego`,
  `cargo-credential-prego` and `docker-credential-prego`, and `tools/publish-prego-cli.sh`. The GitHub org,
  URLs, domains and crate names do not change. The Cargo.toml fields reach crates.io with the next release.

## [0.11.0] - 2026-11-17

### Changed

- Release 0.11.0: the default control host is `api.prego.k8skill.com` (ADR-0054). The default STS URL is
  `https://api.prego.k8skill.com/v1/sts/token`. sts.prego.k8skill.com is an alias and keeps working. PROTOCOL.md
  1.12.0 (the api host, with a note on the alias; the OCI realm in the registry's challenge stays on the sts
  name), the `docs/openapi.yaml` servers, `README.md`, the guides, the website and the admin examples (Ansible,
  OpenTofu, `prego-admin-token.sh`) use the api host.
- Token lifetime per grant: 15 to 30 minutes on Indie, Org and Publisher (registry 1.16.0); fixed 15 minutes on
  Trial and Consumer; 15 minutes by default. `README.md`, `PROTOCOL.md` 2.1, `docs/ci.md`, `docs/go-quickstart.md`,
  `docs/npm-quickstart.md`, `docs/openapi.yaml` and the website.
- `docs/openapi.yaml` 1.6.0: `tenant_name` and `plan` in the `GET /v1/admin/me` memberships;
  `PATCH /v1/admin/tenants/{tenant}/namespaces/{ns}` (the description); `GET .../packs/history`;
  `?namespace=` on the tenant detail with `namespace_usage`; the `409` when an owner removes itself; the
  namespace delete `blockers`; `POST .../domains` and `POST .../domains/{id}/verify` with `403 plan_limit` on
  Indie; `GET .../audit/access`.
- `docs/frontline-ci-publish.md`: "a usage pack ($25)", and egress bandwidth for pulls does not count toward usage.
- crates.io has all five crates at 0.10.0 (`prego`, `prego-auth`, `cargo-credential-prego`,
  `docker-credential-prego` and the alias `prego-cli`): `README.md`, the website, `docs/consumer-quickstart.md`
  and `docs/go-quickstart.md`. The website install script line no longer pins 0.4.0, and the consumer quickstart
  download uses `VERSION=0.10.0`.

## [0.10.0] - 2026-11-14

### Added

- Adapters: `docs/adapters-quickstart.md`, a README section, the `#adapters` section and a guide card on the
  website, with the `prego adapter get`, peft `PeftModel` and vLLM snippets.
- `tools/publish-prego-cli.sh` and `tools/prego-cli/README.md`: publish the crates.io crate `prego-cli`, an alias
  of `prego` (same source, same version, same binary `prego`), from a signed tag. Dry run by default; `--publish`
  publishes. README: the alias in the Install section and the publish step in the Release section. CI runs
  shellcheck on the script.
- `docs/consumer-quickstart.md` and `docs/ci.md`: the "Name each registry once" warning. When two Cargo
  config files set `credential-provider` for the same registry, Cargo joins the arrays and every fetch fails with
  ``prego: unknown argument `cargo-credential-prego` ``.

### Changed

- Token lifetime per grant: 5 to 30 minutes on Indie, Org and Publisher, 15 minutes by default (registry
  1.10.1). The 1-minute floor on Publisher is gone from `site/index.html`, `README.md`, PROTOCOL.md 1.11.1
  (section 2.1), `docs/openapi.yaml` 1.5.1, `docs/go-quickstart.md`, `docs/npm-quickstart.md` and `docs/ci.md`.
  The tools still handle a token of any lifetime.
- Release 0.10.0: Adapters (registry 1.11.1, Publisher plan), with the guide `docs/adapters-quickstart.md`.

## [0.9.0] - 2026-11-08

### Added

- Python packages: `docs/python-quickstart.md`, a README section, PROTOCOL.md 1.11.0 section 13 (URLs,
  tokens, client settings, upload), and the keyring backend `keyrings.prego` 0.1.0 in `keyrings-prego/` with
  its own CI job (built and tested, not published).
- `.gitignore`: Python caches and `keyrings-prego/dist/`.

### Changed

- Release 0.9.0: Python packages (registry 1.9.0), with the guide `docs/python-quickstart.md`.
- `docs/release-variables.md`: FAQ "Are Release Variables a secrets manager?".
- Docs: crates.io has all four crates at 0.8.0 (`README.md`, `docs/consumer-quickstart.md`,
  `docs/go-quickstart.md`); the README release steps name `cargo publish --workspace --locked`.

## [0.8.0] - 2026-11-08

### Added

- `docs/release-variables.md`: the Release Variables guide for `prego env` (0.8.0). README, the website and
  PROTOCOL.md 1.10.0 section 12 (routes, RFC 8785 hashes, env output) and the `vars:write` admin scope.
- `docs/openapi.yaml` 1.5.0: the Release Variables routes (`/v1/vars/*` and `/v1/admin/tenants/{tenant}/vars/*`),
  their schemas, the `vars:write` scope and the new error codes and fields.

### Changed

- Release 0.8.0: `prego env` for Release Variables (registry 1.8.0), with the guide
  `docs/release-variables.md`, the website section, PROTOCOL.md 1.10.0 and `docs/openapi.yaml` 1.5.0.
- Go `.netrc` with an API key (registry 1.6.0): the Go quickstart has a "Last resort" section with the grant
  switch "Allow this API key in .netrc" and the new `401` text; PROTOCOL.md 1.9.0 section 9.2 and the website
  say the same. `prego go-auth` stays first.
- Go `.netrc` docs: the deploy step also opened the Go read grants that other tenants gave to those keys'
  tenants, it ran within an hour of the deploy, and an `ecosystem = any` grant cannot have the switch.
- `examples/` and `docs/frontline-ci-publish.md` pin prego-clients 0.7.0; the guide's install step has the
  SHA-256 of the 0.7.0 archive.

## [0.7.0] - 2026-11-07

### Changed

- Release 0.7.0: `prego login` for registry 1.5.2 and console 0.14.2 in production. The website and the README
  show the console page `app.prego.k8skill.com/device`, the quick start downloads `install.sh` from the release
  (the site does not serve it), npm is no longer "coming soon", and the verify examples use 0.7.0.

### Added

- `prego login`, `prego logout` and `prego status`: a device login for people on a laptop. No action is
  needed: API keys and workload identity keep working and come first.
- Docs for `prego login`: README "Quick start on a laptop", the four quickstarts start with `prego login` on a
  laptop, the CI guide says CI never uses it, PROTOCOL.md 1.8.0 section 11 (device login, refresh, revoke,
  storage) and the Docker helper with a session, SECURITY.md (storage per OS, no plain file, the marker file,
  a lost laptop), OpenAPI 1.4.0 (the device routes and the refresh at the edge code token URL), and the website
  ("Log in on a laptop", "Lost laptop?", the login session source).
- The release workflow builds the macOS binaries on a macOS 15 runner (the keychain code needs the macOS SDK),
  and CI has a macOS build and test job.
- PROTOCOL.md section 11: the Docker helper takes its secret from the session refresh with at least half of its
  lifetime left (registry 1.5.0 refuses a realm token as a password), and a `401 invalid_grant` (ended trial)
  on a refresh keeps the session.
- PROTOCOL.md section 11.3: a stop of the tenant (usage limit) during the login or a refresh is shown with "try
  again after the reset or ask the owner".
- `docs/frontline-ci-publish.md`: publish crates, images, npm packages and Go modules to Prego from GitHub
  Actions or GitLab CI next to a registry of record, with the 0.6.0 install lines and the edge code. README links
  to it.
- `examples/`: pin prego-clients 0.6.0, and add the tenant's edge code where a tool requests a token (Cargo
  config, OpenTofu, Ansible, the GitHub Actions image job). The `docker login` jobs need no edge code.

## [0.6.0] - 2026-11-06

### Changed

- Release 0.6.0, for the registry 1.4.0 production cut-over: npm packages and the edge code token URLs.
  Website: the "Coming soon" marks and their CSS are removed, and the Cargo section and the options table
  show the edge code. The site shows 0.6.0 as the newest version.
- Merge of `main` with the 0.6.0-rc.1 changes (release workflow pre-release flags, Pages version stamp).

## [0.6.0-rc.1] - 2026-11-05

### Changed

- Release 0.6.0-rc.1, a GitHub pre-release for tests on staging: npm packages and the edge code token URLs.
  The release workflow makes a tag with `-` a pre-release that is not Latest, so `releases/latest` and the
  install script without `--version` still give the newest X.Y.Z release. `install.sh --version` also
  takes `X.Y.Z-rc.N`.
- The Pages workflow shows the newest X.Y.Z release tag on the site when `prego/Cargo.toml` has a
  pre-release version, so the site never shows an rc. It fails if it finds no such tag.
- PROTOCOL.md 1.7.0: the edge code. Registry tokens at `POST /v1/sts/token/e/<edge code>`, the OCI realm at
  `/v1/oci/token/e/<edge code>`, the refusals for the URL without the code, and the settings key `edge_code`.
  README, quickstarts and CI examples set `PREGO_EDGE_CODE`.
- The Unreleased items in every CHANGELOG move under `## [0.5.0] - 2026-11-04`.
- PROTOCOL.md 1.6.0: section 10, npm packages (client files, tokens, trusted publishing), and the settings
  key `npm_host`.
- CI installs pnpm 10.28.0 and runs the live npm and pnpm tests (`PREGO_TEST_NPM=1`).
- The Go quickstart and PROTOCOL.md section 9.3 name 0.5.0, not 0.4.1, for the 300 MiB check before the
  upload. There was no 0.4.1 release.
- Website footer: the version and the commit of the deploy, on the right of the copyright line. The Pages
  workflow fills them in from `prego/Cargo.toml` and the commit, and also the hero version. The site deploys
  on every push to `main`.
- npm quickstart: `npm whoami` and `npm ping` with `--registry`; Prego's message on a `401` is an
  `npm notice` line next to npm's "Unable to authenticate"; npm 11 refuses a republish before any request,
  npm 10 shows the `403`.
- Website: a "Go modules" section and a "Go" nav item; an "npm packages" section and nav item marked
  "Coming soon" until the npm host is live; the Go and npm quickstarts in the footer links; the hero names
  Go modules and version 0.5.0. The README top section names crates, images, Go modules and npm packages.

### Added

- `docs/npm-quickstart.md`: install, publish, CI, trusted publishing from GitLab CI and GitHub Actions, and
  dependency confusion. Links from the README and the website.

## [0.5.1] - 2026-11-05

### Changed

- Release 0.5.1: the 0.5.0 code, released again from the new public repository (fresh history, signed commits).
  0.5.0 stays in the archived repository; it is not tagged again here.

## [0.5.0] - 2026-11-04

### Changed

- Token lifetime per grant (registry 1.2.0): PROTOCOL.md 1.5.0 (the `resource` field, section 2.1 Token
  lifetime with the plan ranges, section 2.2 Rate limits, the client rules for expiry, cache margin, `429`
  and `invalid_target`), README section "Token lifetime", and the lifetime text in the Go, OCI, consumer and
  CI guides, the crate READMEs and the site.
- `docs/openapi.yaml` 1.3.0: STS `resource`, `expires_in` 60 to 1800, `429` with `Retry-After` and the
  per-tenant budget; grant fields `ecosystem`, `token_ttl_minutes`, `effective_token_ttl_minutes`,
  `ineffective_actions`, `broad` and `created_by_principal`; action `delete`; the `effective` route;
  tenant `PATCH` with `separate_publish_delete`; principal `admin_namespace_id`; error codes
  `token_ttl_out_of_range`, `action_not_supported`, `broad_grant_needs_confirm`, `grant_ceiling`,
  `separation_of_duties`, `admin_namespace` and `admin_namespace_required`. New fields are marked
  "registry 1.2.0".
- Go zip cap 300 MiB in `docs/go-quickstart.md` (limits and a new error row), README, the site and
  PROTOCOL.md 1.4.1 (section 9.3, limits).
- Install and verify examples use the 0.4.0 release (README, site, `docs/consumer-quickstart.md`). The
  crates.io lines stay at 0.3.0.

## [0.4.0] - 2026-11-04

### Added

- `docs/go-quickstart.md` (from 0.4.0): connect Go with `prego setup go`, the GOAUTH helper, publish with
  `prego go publish`, CI, old Go with `prego exec`, the privacy note on module paths, and the errors. README
  section "Go modules", site card, and settings keys `go_hosts` and `go_prefixes`.

### Changed

- PROTOCOL.md 1.4.0: section 9 (Go modules: the GOAUTH helper, `.netrc`, and publish) and the Go keys in
  section 8.
- Docs for OCI and 0.3.0: new `docs/oci-quickstart.md` (Docker, Podman, crane, ORAS, Helm, cosign,
  multi-platform images, big layers, Kubernetes `imagePullSecret`, errors); image jobs in `docs/ci.md`; README
  sections "Push and pull images" and "Not in 1.0.0", crates.io and the 0.3.0 install line; examples pinned to
  0.3.0, with new GitLab and GitHub Actions image jobs and a Kubernetes pull secret; the site shows 0.3.0, all
  three tools, OCI and the cosign check.
- Changelogs: the 0.3.0 items of each crate and of this file are under `[0.3.0] - 2026-11-04`. The older
  items of this file are under "Up to 0.2.0".

## [0.3.0] - 2026-11-04

### Added

- Signed releases: the release workflow signs `SHA256SUMS` with cosign (keyless, with the GitHub OIDC identity of
  `release.yml` at the tag) and attaches the bundle `SHA256SUMS.sigstore.json`. The README section "Verify a
  release" and the notes in `install.sh` give the `cosign verify-blob` command.

### Changed

- PROTOCOL.md 1.3.0: OCI clients keep one registry token per scope set and send at most 60 realm requests
  per minute.
- PROTOCOL.md section 7: chunked uploads. README: `prego oci push` replaces the 0.3.0 note in the layer limit
  paragraph.

## Up to 0.2.0

Repository changes up to release 0.2.0 (this file had no version headings before 0.3.0).

### Changed

- Product name: Prego by Katskill (README, crate READMEs, API spec, site). Release 0.1.2 of both crates.
- License is Apache-2.0 only from 0.1.1 (license change): `LICENSE-APACHE` renamed to `LICENSE`, `LICENSE-MIT`
  removed, `NOTICE` added. README, site and release archives updated. Version 0.1.0 stays available under
  `MIT OR Apache-2.0`.
- Changelogs and code comments no longer cite internal design record numbers.
- Release 0.1.1 of `prego-auth` and `cargo-credential-prego`.

### Added

- Release 0.2.0 of all crates with one tag, `prego-clients-vX.Y.Z` (was `cargo-credential-prego-vX.Y.Z`).
  `release.yml` builds `cargo-credential-prego`, `docker-credential-prego` and `prego` for Linux x86_64 and
  aarch64 (musl) and macOS arm64. Each release has one archive with all three binaries per target, one archive
  per binary, a `.sha256` file for each archive, `SHA256SUMS` and `install.sh`. The Intel Mac build is
  removed. No crates.io publish step.
- `install.sh`: downloads the archive for the machine, checks its SHA-256 sum, and copies the three binaries
  to `~/.local/bin` (or `--dir`). No `sudo`.
- CI runs `shellcheck` on `install.sh`.
- `README.md`: install with `install.sh`, the new tag and archive names, and the 95 MiB layer limit of
  `docker push` until `prego oci push` in 0.3.0. Quickstart, examples and site use release 0.2.0 and the new
  tag.
- `prego` 0.2.0: CLI with `token`, `whoami`, `setup cargo` and `setup docker`. README section "The prego CLI".
  `NOTICE` names `prego`.
- `docker-credential-prego` 0.2.0: Docker credential helper for the Prego OCI registry.
- `PROTOCOL.md` 1.2.0: section 7 (the OCI token realm and the Docker credential helper) and section 8 (the
  settings file `prego/config.toml`).
- `README.md`: "Configure Docker" and "Settings file" sections. `NOTICE` names `docker-credential-prego`.
- Site: the guide and example cards mention managing Prego from CI with an admin token.
- `examples/admin/`: `prego-admin-token.sh` (admin token exchange with curl, token on stdin), a GitLab plan and
  apply job, an Ansible playbook that creates missing grants, and an OpenTofu read-only grant drift check.
- Admin token docs: `PROTOCOL.md` 1.1.0 section 4 (the `prego-admin` audience, admin scopes, errors `invalid_target`
  and `invalid_scope`), `docs/openapi.yaml` 1.2.0 (admin token security scheme, scope per admin operation,
  human-only operations, `admin_scopes` on principals, audit `actor_kind`), and a "Manage Prego from CI" section
  in `docs/ci.md`. Removed the statement that admin access is not supported from CI.
- `README.md`: a pre-release notice and badges (crates.io, docs.rs, CI, license, MSRV).
- User docs: `docs/openapi.yaml` (OpenAPI 3.1 of the public API), `docs/consumer-quickstart.md`, `docs/ci.md`,
  and `examples/` for GitHub Actions, GitLab CI, Cargo config, OpenTofu and Ansible (consumer side only).
  Linked from the README and the site.
- Site: a Guides section and footer links to the quickstart, the CI guide, the examples and the API reference.
- `README.md`, `PROTOCOL.md` (public STS contract and identity sources), `SECURITY.md`.
- Dual license files `LICENSE-MIT` and `LICENSE-APACHE` (Katskill LLC).
- Cargo workspace with the crates `prego-auth` and `cargo-credential-prego`. Resolver 3 keeps dependencies
  on Rust 1.91.
- `SECURITY.md`: the contact address `security@k8skill.com` is final.
- `README.md` and `PROTOCOL.md`: client safety rules (no cache, https and no redirects, TLS
  checks always on, `PREGO_CA_FILE`, auto mode fails closed).
- `.gitlab-ci.yml`: lint, test (with and without feature `spiffe`), release builds for four targets with
  cargo-zigbuild, and on tag `cargo-credential-prego-vX.Y.Z`: tag check, release with SHA-256 sums, and
  crates.io publish (needs `CARGO_REGISTRY_TOKEN`).
- GitHub Actions: `ci.yml` (fmt, clippy and tests with and without default features), `release.yml` (tag
  check, four release binaries with cargo-zigbuild, GitHub release with SHA-256 sums; no crates.io publish yet)
  and `pages.yml`. All actions are pinned to full commit SHAs.
- `site/`: the website for clients.prego.k8skill.com (GitHub Pages) in the Prego look, light and dark
  themes, self-hosted OFL fonts with their licenses, a strict self-only CSP, no external requests.
- `README.md`: links to the website and the GitHub release page; the release and CI steps for GitHub.

### Removed

- `.gitlab-ci.yml`. The public repository is on GitHub.
