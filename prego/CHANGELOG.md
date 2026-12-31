# Changelog

All notable changes to `prego` are listed here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the crate uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.10.0] - 2026-12-30

Version 1.10.0 (minor): OpenTofu and Terraform modules (`prego tf publish`, `prego tf token`), and
`prego verify build --label`.

### Added

- `prego tf publish <dir> --version X.Y.Z [--namespace] [--name --system] [--host] [--out] [--dry-run]` (ADR-0076):
  packs a module folder as a reproducible `.tar.gz` (sorted paths, time 1980-01-01, owner 0:0, modes 0644 or 0755,
  no gzip name or time), leaves out `.terraform/`, `.git/` and `*.tfstate*`, refuses symbolic links, checks a `.tf`
  or `.tofu` file in the top folder and the caps (10,000 files, 64 MiB), uploads it in an upload session and prints
  the source line `<host>/<tenant>_<namespace>/<name>/<system>`. A second publish of a version is refused (`409`).
  Without `--name` and `--system`, a folder name `terraform-<system>-<name>` gives them. After `tf`, `--version`
  takes a value; `prego --version` is unchanged.
- `prego tf publish` uses the tfmodule wire of registry 1.46.0: the open body is `{"version","size","sha256"}`, the
  parts go to `.../uploads/<id>/parts/<n>`, and the commit has an empty body. It checks the address rules of the
  OpenTofu and Terraform parsers before it sends anything: a system has only `a-z` and `0-9`, a name does not end
  with `-`, and `<tenant>_<namespace>` has at most 64 characters. A `409` at commit, or `invalid_archive`, cancels
  the upload with a clear message. The source line and `attestation_id` come from the commit answer.
- `prego tf token [--host]`: a registry token for the whole module host (STS `resource` `https://<host>/`), for
  `TF_TOKEN_tf_prego_k8skill_com` in CI. `PREGO_TF_HOST` sets the host.
- `prego verify build:<tenant>/<namespace>/<stream> --label <label>`: verify the build with this label. prego looks
  up the build ID first (no download), prints `label <label> is build <id>`, then checks the build as for
  `@<build-id>`. Works with `--kind promote` and `--no-content`. `--label` with `@<build-id>`, or with another type,
  is a usage error (exit 2). A label that does not exist exits with 2. The help lists the `build` type.

## [1.9.0] - 2026-12-25

Version 1.9.0 (minor): `prego build show`, and the waits for a busy registry database.

### Added

- `prego build show <stream> <build-id>|--commit|--run|--label|--latest [--ref] [--json]`: check one build with
  `GET .../{stream}/lookup` and download nothing. It prints the build ID, label, promoted state or expiry, level,
  commit, ref, run, attestation ID, and the sha256, size and name of each file. `--json` prints the answer as it is.
  Exit codes: 0 found, 3 no such build (or no grant), 1 another error.

### Changed

- A busy registry database (`503` with `Retry-After`, registry 1.44.1): every read (`GET`, `HEAD`) and the token
  exchange is tried again after `Retry-After` (at most 30 s), at most two times, with one line on stderr. A write
  (publish, push, delete, tag) is not sent again by itself. After the last try, `prego` shows the message of the
  registry. Control requests can take 30 s, not 10 s, so `prego` no longer gives up before the registry answers.
- `prego oci push`, `prego adapter push`, `prego go publish` and the other commands with their own retry loop do not
  send a read again a second time on top of that, and wait for `Retry-After` of a `503` when they send a part again.

## [1.8.0] - 2026-12-17

Version 1.8.0 (minor): `prego sbom` and `prego vuln` for SBOMs and vulnerability reports (ADR-0071), with
`prego sbom push --oci`. Released together with the registry and the console.

### Added

- `prego sbom push|list|get|pull|search` (ADR-0071, api.md section 17): SBOMs (CycloneDX JSON 1.4 to 1.7, SPDX JSON
  2.3, at most 32 MiB) as immutable versions with a subject (`<type>:<namespace>/<name>@<version>` or
  `sha256:<hex>`). `push` refuses XML, tag-value, SPDX 2.2 and older, and SPDX 3.0 before the upload. `pull` checks
  the document against `X-Prego-Sha256`. `search` finds a component by purl or name across the tenant. `badge <tenant> <subject>...` prints, for each subject, the
  newest SBOM version and the CVE counts after VEX with the scan age and the stale mark (`--json` too).
- `prego vuln push|list|get|vex`: vulnerability reports of an SBOM version. `push` uploads Grype, Trivy or
  OSV-Scanner JSON, or CycloneDX VEX, as a new scan and prints the CVE counts by severity with the scan age. `get`
  shows the findings (filters `--severity`, `--vex-status`) or the scan file as uploaded (`--original`). `vex`
  attaches OpenVEX or CSAF VEX. Every report answer says that the report is informational. Checked against api.md
  section 17 as merged (monorepo 742463c): Phase 1 has no search across scans by advisory ID; the vulnerability
  reports quickstart says to search the component with `prego sbom search` instead.
- `prego sbom push <file> --oci <image>:<tag>|@sha256:<hex>` (api.md 17.7): writes the SBOM into the image's
  repository as an OCI referrer (one SBOM layer, the empty config, the image manifest as `subject`, no time in it, so
  the same push again is no change), then reads back the SBOM version that Prego indexes
  (`<tenant>/<namespace>/<repo>@oci-<16 hex>`). If Prego does not index it, the command says so and exits non-zero.
  `prego vuln get` marks a VEX status that comes from the scan file (`vex_source: "scan"`). Checked against api.md
  1.20.8 (monorepo f75f9a5).

## [1.7.0] - 2026-12-15

Version 1.7.0 (minor) with `prego-auth` 1.7.0: large blobs (5 GiB and more) push to registry 1.40.1 and later
(see Fixed).

### Fixed

- `prego oci push` and `prego adapter push`: the final `PUT` of a blob waits up to max(120 s, 60 s + 40 s per GiB)
  for the answer (it was 120 s). The registry checks the sha256 of the whole blob in that request, so a 5 GiB blob
  answered after about 135 s and the push failed. While the registry answers `503` with `Retry-After` (the blob is
  still being checked), another `5xx` or a network error, prego sends the close again after `Retry-After` until that
  time has passed (it was 3 tries), then checks if the repository has the blob.
- `prego build push`: the last part of each file waits up to the same time for the answer, because the registry
  checks the sha256 of the whole file before it answers.

## [1.6.2] - 2026-12-14

Version 1.6.2 (patch) with `prego-auth` 1.6.2 (session storage on the keyring 4 crates). No change in the `prego`
code.

## [1.6.1] - 2026-12-06

Version 1.6.1 (patch). No change in `prego`.

### Changed

- `Cargo.lock`: `pin-project-lite` 0.2.19 (was 0.2.17, which is yanked on crates.io). No code change.

## [1.6.0] - 2026-12-02

Version 1.6.0 (minor).

### Added

- `prego login --admin [--write]` (registry 1.36.0, tenant admin MCP 1.1.0, ADR-0064 section 4.2 P1): signs in to
  an admin session for the tenant admin MCP. Read needs any role; `--write` needs the admin or owner role and a
  passkey. The session is kept in secure storage next to the package session and never gives a registry token.
- `prego mcp-header`: prints `{"Authorization":"Bearer <admin MCP session token>"}`, the JSON object that a Claude
  Code `headersHelper` reads. The token (15 minutes) is kept and used again while it is fresh.
- `prego logout --admin` ends the admin session. `prego status` shows the package session and the admin session.
  A plain `prego logout` says when an admin session is still active.

### Changed

- A new `prego login` (or `prego login --admin`) ends the older session of the same kind on this computer at the STS
  after it stores the new one, and deletes the older session's cached tokens. Before, the older session stayed live
  on the server until it expired, and counted against the session caps (10 sessions; 3 admin sessions). If the STS
  does not confirm the end, `prego` shows a warning; the new session stays.
- `prego login` (also with `--admin`) shows the approval page with the code in it (`verification_uri_complete`) when
  the STS gives one, so the person does not have to type the code. The code is still shown, to check on the page.

### Fixed

- A 403 with a message from the registry now shows only that message (for example "403 forbidden: uploads by API
  keys are off"). Before, prego also added its generic hint ("you can read it, but you have no grant…"), which could
  give the wrong cause. A 403 without a message keeps the generic hint. This applies to the commands that use the
  registry JSON errors: `build`, `apispec`, `verify`, `keys`, `a2a`, `snippet`, `context` and `sqlite`.
- `prego go publish`, `prego python publish` and the OCI push: a 403 with a message from the registry now shows only
  that message, without prego's generic hint. A 403 without a message keeps the hint.

## [1.5.0] - 2026-12-01

Version 1.5.0 (minor).

### Added

- `prego build` (ADR-0066, build artifacts; needs the registry with ADR-0066, 1.33.0):
  - `push <stream> <file>... [--promote <label>] [--release-url <url>] [--message <text>] [--expires-in <days>]`
    uploads 1 to 32 files as one build, in parts of at most 95 MiB, with the sha256 of each file computed first. A
    refused file (Prego computed another sha256) cancels the upload; nothing is stored. It prints the build ID.
  - `get <stream> <build-id>|--commit <sha>|--run <id>|--label <label>|--latest [--ref <ref>] [--out <folder>]
    [--no-verify]` downloads the files of one build and checks the sha256 of each one against the file list. It
    follows the 60 s storage link without the token, and it does not replace a file that exists. (ADR-0066 names
    the label selector `--version`; that is prego's global flag, so the option is `--label`.)
  - `list <stream> [--commit] [--ref] [--run] [--promoted] [--limit] [--json]` and
    `promote <stream> <build-id> <label>` or `promote <stream> <label> --commit <sha>`.
  - Checks before any request: file names (`[A-Za-z0-9._+-]`, 1 to 128, not starting with `.`, unique), regular
    files only, `--release-url` (`https://`, at most 2,048 characters, no user name), `--expires-in` (3 to 360),
    the label and the selectors.
  - `push` opens each file once without following a symbolic link (`O_NOFOLLOW`) and checks the type on the open
    file, so a link or a FIFO put in place during the run is not read. Before it sends a file, it checks that the
    file is still the one it hashed (same device, inode and size).
  - `get` never replaces a file, also one that appears during the download: the file is put in place with a hard
    link (or a copy to a new file). It refuses a file list with the same name two times, and it does not delete or
    use a temporary file `.<name>.prego-tmp` from an earlier run.
- `prego verify build:<tenant>/<namespace>/<stream>@<build-id>` (api.md section 16.3): the content step downloads
  each file of the build (the storage link without the token, nothing written to disk) and compares its sha256 with
  the subject of that file. `--kind promote` checks the promote attestation: its `version` is the label, so prego
  checks `version_id` against the build ID. The facts also show `promoted_at` and `publish_attestation_id`.

## [1.4.0] - 2026-11-30

Version 1.4.0 (minor).

### Added

- `prego verify <type>:<tenant>/<namespace>/<name>[@<version>]` (ADR-0065 section 7; needs the registry with
  ADR-0065, 1.32.0): gets the publish attestation of a version from
  `/v1/attestations/{tenant}/{namespace}/{type}/{name}/{version}`, checks its DSSE signature (ES256) with the Prego
  attestation keys from `/.well-known/prego-attestation-keys.json` (or a local file, `--keys`), checks that it
  names this version, downloads the content and recomputes the subject digest, and prints the facts (level,
  CI issuer, repository, ref, commit, workflow, run). Types: `cargo`, `npm`, `go`, `python`, `oci`, `snippet`,
  `context`, `sqlite`, `key`, `a2a`, `rv` (Release Variables: `rv:<t>/<ns>/<package>@<package-version>#<n>`) and
  `apispec` (the document as published, checked against the version hash).
  Without `@<version>`, the latest version; an OCI tag is resolved to the manifest digest. Python: each file of a
  release has its own attestation (`?file=<filename>`), so verify checks and prints each file (the files can come
  from different jobs); with `--no-content` it takes the file list from the registry. Policy options:
  `--repository`, `--ref`, `--sha`, `--level`, `--hosted-runner`. Also `--no-content`, `--registry <host>`,
  `--kind promote` (build artifacts, ADR-0066) and `--json`. A download that the registry answers with a storage link
  (`307`) is followed one time, without the token, so the token never goes to another host. Exit codes: 0 verified;
  1 a signature, version, digest or policy mismatch; 3 no attestation (published before attestations started); 2 a
  usage or network error. The attestation says who published the bytes and from which pipeline. It does not say
  that the bytes were built from that source.
- `prego apispec` (ADR-0067, API specs; needs the registry with ADR-0067): `push <file> <ref>@<version>
  [--message] [--tag]` publishes an OpenAPI 3.0 or 3.1 document (JSON or YAML, at most 4 MiB) as a version with a
  SemVer label; `get <ref>[@<version>] [--format json|yaml] [--expect <hash>] [--out <file>]` writes the document
  (default: the highest version, the bytes as published, checked against the version hash); `diff <ref>@<a>
  <ref>@<b> [--json]` prints the registry's informational diff at the API level, so the CLI and the console show the
  same list. Before the upload, `push` checks the size, the `openapi` field (3.0.x or 3.1.x) and refuses Swagger 2.0
  with the registry's hint; nothing is sent then. The registry does the full check.
- `prego apispec` and GraphQL schemas (ADR-0067 Amendment 1): `push` takes a `.graphql` or `.gql` file, or a folder
  of them joined in path order, and sends it as `application/graphql`. Before the upload it refuses an executable
  definition (a query, mutation, subscription, shorthand query or fragment), with the line and column. `get
  --format graphql`; a GraphQL version is always the SDL as published. The diff prints the GraphQL changes by
  schema coordinate.

### Changed

- The Go module zip reader stops at 500 MiB of uncompressed content (the Go module limit), so a zip bomb from a
  registry stops early. `prego verify` uses it for the `h1:` hash.

### Tests

- No test leaves a temp directory. Each test makes its temp directory with `prego_auth::testing::TempDir`. When
  the test ends, also after a failure, the guard overwrites each file with zeros and removes the directory. The
  directories hold test private keys, tokens and session files. Before, the tests of `prego keys`, `prego a2a`,
  `prego adapter`, `prego login` and the Python commands left `prego-keys-a2a-*`, `prego-keys-*`,
  `prego-keyfile-*`, `prego-adapter-*`, `prego-login-*` and `prego-py-*` in the system temp directory. The other
  tests (cli, context, env, go, npm, oci, snippet, sqlite, docker config, Go token cache) removed theirs only when
  they passed.

## [1.3.0] - 2026-11-25

Version 1.3.0 (minor).

### Added

- `prego keys` (ADR-0061, Keys and Certificates; needs the registry with ADR-0061): `push <file>... <ref>
  [--type ssh|openpgp|jwk|pem-public-key|x509]`, `get [--entry <index>] [--expect <hash>]`, `ls`, `log`, `tag`,
  `rollback`, `revoke --reason`, `fingerprint <file>` (offline) and `new --alg ed25519|es256 <ref>` (the private
  key goes to a local file with mode 0600, never replaced and never sent; the public JWK is added to the current
  entries of the item). Before any upload, every file is checked for private key material (PEM private key
  labels, OpenSSH and OpenPGP private keys and secret-key packets, JWK private members, PKCS #12), also outside
  the declared entry, and the push stops with the ADR-0061 item 2.4 message ("Keys and Certificates holds public
  keys and certificates only. Entry <index> holds a private key (<kind>). <hint>"). Each entry is checked as its
  type with the registry rules (RSA at least 3072 bits for ssh, 2048 for jwk and pem-public-key; no DSA; OpenPGP
  v4 only; at most 100 certificates in an x509 entry). The version hash (ADR-0061 section 4a) is computed
  offline. Fingerprints: `SHA256:<base64>` (ssh; the certified key for a certificate), the v4 hex fingerprint
  (openpgp), `sha256:<hex>` of the DER (x509), the RFC 7638 thumbprint (jwk, pem-public-key).
- `prego a2a` (ADR-0062, A2A Agent Cards; needs the registry with ADR-0062): `check <folder|file> [--key-file
  <file>] [--key <ref>]` (offline A2A 1.0 check, then the signatures), `push <folder|file> <ref> --sign <key file>
  --key <key ref> [--no-source]`, `get <ref>[@<v>] [<folder>] [--card <file>] [--expect <hash>] [--verify]`, `ls`,
  `log`, `diff`, `tag`, `rollback`, and `upgrade <file> [-o <file>] [--force]`. A2A 1.0 only: the card rule of the
  pinned A2A v1.0.1 proto (only known fields, REQUIRED fields set and not empty, oneof of security schemes and
  OAuth flows); a 0.3 card gets "A2A 1.0 only. Card <file> looks like A2A 0.3 (<reason>). Run `prego a2a upgrade
  <file>` ...". `push --sign` adds the source extension (`https://prego.k8skill.com/ext/a2a-source/v1`, tenant,
  namespace, set) to each card, signs each card with an A2A 1.0 signature (JWS over the RFC 8785 form of the card
  without `signatures` and without default values, A2A 1.0 section 8.4; protected header `alg`, `typ` JOSE, `kid`
  = RFC 7638 thumbprint, `prego_key`) and the set (ADR-0061 section 3, `.prego/set.jws.json`), on this computer,
  and checks before the push that the key is in Keys and Certificates and not revoked. `get --verify` checks the
  set signature and a signature on every card with the keys from Keys and Certificates and the reader's own
  grants; a revoked key fails with the date and reason; no read on the key item gives "verify needs read on key
  <ref> (type Keys and Certificates); ask an admin of <tenant> for a grant". `upgrade` converts an A2A 0.3 card to
  1.0 offline (no account needed), prints each change, stops at a field it cannot map with certainty (JSON
  pointer), and writes `agent-card.json` next to the input by default; the output is unsigned.
- `prego keys new --alg ed25519` writes the private key as PKCS #8 v1 (RFC 5208, RFC 8410 section 7: no public key
  field), so OpenSSL 3.0 (for example on Debian bookworm) and other tools read it; ring writes v2, which OpenSSL 3.0
  refuses. `--sign` and `--key-file` read v1 and v2. ES256 files were already v1. A test runs `openssl pkey` on new
  key files when `openssl` is on the PATH (staging e2e on registry 1.30.0).
- A 404 on a key item or a card set gives the grant text of ADR-0061 section 3.6 and ADR-0062 section 5 first, also
  when the registry answer has a request id: "read on key <ref> (type Keys and Certificates) is missing; ask an
  admin of <tenant> for a grant", "read on a2a set <ref> (type A2A Agent Cards) is missing; ask an admin of
  <tenant> for a grant", then the registry detail in brackets. Before, the request id at the end hid the grant text
  (staging e2e keys-e2e step G).
- Signing on this computer with ring (already in the tree through rustls): EdDSA (Ed25519), ES256, ES384, PS256 and
  RS256 verify; Ed25519, ES256, ES384 and PS256 signing from PKCS #8 key files.
- A missing grant names the grant and the item: "read on a2a set <ref> (type A2A Agent Cards) is missing ...",
  "read on key <ref> (type Keys and Certificates) is missing ...".
- Tests: every case of the shared ADR-0061/0062 vectors (`tests/vectors/{signing,keys,a2a}/`: JCS, RFC 7638, set
  payloads, JWS verify rules, key entries, private material, version hashes, the A2A card rule, 0.3 detection,
  card and set signatures, upgrade), and `keys new` -> `a2a push --sign` -> `a2a get --verify` against a mock
  registry.

- `prego login --namespace <ns>` (minor): the login session asks for that namespace, not only `default`. Give it
  up to 10 times (one access item each; the same namespace two times is one item). `prego login` checks each slug
  with the rule of the server (`^[a-z][a-z0-9-]{1,38}[a-z0-9]$`) and the count before the request; a bad one
  makes no request. No `--namespace` sends the same body as before (namespace `default`). `prego status` shows
  the namespaces. Fixes: a login session could reach only namespace `default`.

## [1.2.0] - 2026-11-20

### Added

- `prego sqlite` (ADR-0059): SQLite snapshots. `save <file.db> <ref> [--compact] [--check quick|full|none]
  [--label k=v]... [--message M] [--tag T]`, `restore <ref>[@<snapshot>] <file.db> [--expect H] [--force]`,
  `ls <tenant>[/<namespace>]`, `log <ref>`, `tag <ref>@<snapshot> <tag>`, `rm <ref>[@<snapshot>] [--yes]`,
  `prune <ref> [--keep N] [--older-than <n>h|<n>d|<n>w] [--yes]`, `set <ref> [--keep-count N] [--keep-days D]` and
  `hash <file.db> [--compact]` (offline). The save makes the copy with SQLite (the online backup API, or
  `VACUUM INTO` with `--compact`), never by copying the file, runs `PRAGMA quick_check` (or `integrity_check`) on
  the copy, and sends it in 64 MiB gzip frames: one `PUT`, or an upload session for more frames. The snapshot
  hash is the `sha256` of the frame hash lines (PROTOCOL.md 16.2). The restore writes `<target>.prego-tmp`,
  checks the snapshot hash, the file `sha256` and `quick_check`, and then renames it; a database with a `-wal` or
  `-journal` file is not replaced unless `--force`. Exit codes: 2 an unknown encryption mode, 3 an `--expect`
  mismatch, 4 a refused save, 5 a failed check. Needs registry 1.26.0.
  Written to the registry route shapes: the restore also checks the frame list, `X-Prego-Sqlite-Hash` and
  `X-Prego-File-Sha256`; a save prints the snapshots that `keep_count` removed (`rotated`); a commit refused with
  `429` is sent again; a file of 0 bytes is refused before the copy; a save of a WAL database that no program
  has open (no `-wal` and no `-shm` file) leaves no `-wal` or `-shm` file next to it: it is opened read-write,
  with no write, and SQLite checkpoints and removes the files at close; if that open fails, read-only, and in a
  folder that the user cannot write, as immutable; a hint is printed when SQLite leaves the files. A save reads
  `GET <d>` first: when the latest snapshot has the same hash, nothing is sent and the exit code is 0 (also within
  the one-save-per-minute limit, which gave `429` and exit code 4 in the staging test); `--tag` then tags the
  latest snapshot. Tested against the shared vectors of
  the registry tests (`tests/vectors/sqlite/`: the hash rule, the frame, snapshot and file hashes, the header
  values, a restore of each accepted file, and no upload for the refused files).
- SQLite 3.54.1 is compiled in, through `rusqlite` 0.41.1 with the `bundled` feature. The release binary is
  about 2.1 MiB larger.

## [1.1.1] - 2026-11-20

### Fixed

- `prego go publish` refuses a `go.mod` larger than 64 KiB before the upload, the registry limit. It took up to
  1 MiB, and the registry then refused a `go.mod` between 64 KiB and 1 MiB with `400`.

## [1.1.0] - 2026-11-20

### Added

- `prego context` (ADR-0058): agent context. Checkpoints of text files (memory, notes, plans, transcripts)
  that agents save and restore with their own identity. `save <folder> <ref> [--session S] [--parent H]
  [--trigger compact|stop|manual|schedule] [--label k=v]... [--message M] [--tag T] [--no-redact]`,
  `restore <ref>[@<checkpoint>] <folder> [--session S] [--expect H]`, `ls <tenant>[/<namespace>]`,
  `log <ref> [--session S]`, `tag <ref>@<checkpoint> <tag>`, `rm <ref>@<checkpoint>` or
  `rm <ref> --session S`, `set <ref> [--keep-days N] [--on-full refuse|drop_oldest]`, and `hash <folder>`
  (offline). The checkpoint hash and the tar form are the Snippets ones, checked against the shared vectors.
- Client redaction, on by default: strings shaped like a Prego API key, a PEM private key, an AWS access key
  ID, a GitHub, GitLab or Slack token, a Stripe live key or a JWT are replaced with `[REDACTED:<kind>]` before
  the upload. `prego` prints how many strings it replaced, never the strings. `--no-redact` turns it off. The
  kinds (`prego_api_key`, `private_key`, `aws_access_key_id`, `github_token`, `github_pat`, `gitlab_token`,
  `slack_token`, `stripe_live_key`, `jwt`) and the test cases are the registry's shared secret-shape vectors
  (`tests/vectors/secrets/`, data only).
- A refused save (any error from the registry or the token exchange, or an upload that is too large) keeps the
  checkpoint in `./.prego-context/<context>-<utc time>.tar.gz` (mode `0600`), prints the path and the error,
  and exits with 4.
- A save that removed the oldest checkpoint without a tag (`on_full = drop_oldest`) says which one. A
  `422 looks_like_secret` lists every match (file and line, never the value).
- `restore` checks the hash of the file list, reads the content by that hash, checks it against the file list,
  and writes only to a new or empty folder: no path leaves the folder, mode `0644` or `0755` only. `--expect`
  exits with 3 on a mismatch, and an encryption mode other than `none` exits with 2; nothing is written in
  both cases.

### Changed

- The Snippets file rules take their size limits from one place, so Snippets (100 files, 1 MiB, 8 MiB) and
  Context (1,000 files, 32 MiB, 128 MiB, upload 32 MiB) share the same path and entry rules. No change for
  `prego snippet`, except that the NUL byte message no longer says "snippet".

## [1.0.0] - 2026-11-20

This release replaces 0.12.0, which was never tagged, and is the first stable release, for paying users. From 1.0.0 the commands, flags, exit codes, config file locations, the credential-provider protocols and PROTOCOL.md keep working within 1.x (README section "Stability").

### Added

- `prego snippet` (ADR-0057, registry 1.24.0): Snippets, named sets of text files with immutable versions.
  `push <folder|file> <ref> [--tag] [--message] [--if-current] [--tar]`, `get <ref>[@<version>] [<folder>]
  [--file P] [--tar] [--expect H]`, `ls <tenant>[/<namespace>]`, `log`, `diff <ref> <v1> <v2>`,
  `tag <ref>@<v> <tag>`, `rollback <ref> --to <v> --reason R`, and `hash <folder|file> [--tar]` (offline).
  The version hash (RFC 8785 canonical file list) and the fixed tar form are written from the ADR text and
  checked against the registry's shared test vectors (`tests/vectors/snippets/`, data only).
- `get` checks the version hash of the file list, reads every file from that exact version by its hash, checks
  each file's size and SHA-256, and writes only to a new or empty folder: no path leaves the folder, mode
  `0644` or `0755` only, and nothing is left behind on an error. `--expect` exits with 3 on a mismatch (local
  or `412`) and writes nothing.
- `push` checks the files first (100 files, 1 MiB each, 8 MiB together, UTF-8 without NUL, path rules
  including no C0, C1 or bidi controls, no two paths equal after Unicode NFC and lowercase, no path that is also a
  folder of another path (also after folding), no symlinks), refuses tags that end in `.tar.gz`, skips a `.git` folder, maps the mode by the owner execute bit, and sends one `.tar.gz` in the
  fixed form.

- An encryption mode other than `none` (header `X-Prego-Encryption` on any snippet read, or
  `encryption.mode` in version metadata) stops with exit code 2 and writes nothing. A missing header or field
  is `none`. `get` makes its folder only after every file is read and checked.

### Changed

- New direct dependency `icu_normalizer` 2.4 (Unicode NFC of snippet paths). It was in the tree already
  through `url` and `idna`; `Cargo.lock` gets no new crate.
- `prego env` and `prego snippet` share the code that gets the control host and the registry token. No change
  in behavior.

## [0.11.0] - 2026-11-17

### Changed

- The default STS URL is `https://api.prego.k8skill.com/v1/sts/token` (ADR-0054, through `prego-auth` 0.11.0).
  sts.prego.k8skill.com is an alias and keeps working. A `prego login` session from an older version stays
  valid. `prego oci push` and `prego adapter` accept the token realm of the registry on the sts name.

## [0.10.0] - 2026-11-14

### Added

- `prego adapter push <folder> <repo>:<version>` and `prego adapter get <repo>:<version> <folder>` (ADR-0052,
  registry 1.11.1, Publisher plan and Trial): AI model adapters as one OCI artifact. The push checks the folder
  with the rules of the registry first (peft config, one safetensors file with a valid header, at most 8 text
  files, 2 GiB, a license) and sends a manifest that is the same for the same files. The get checks the
  SHA-256 of each file, follows the storage link without the registry token, and writes nothing if a check
  fails. Clear messages for `403 plan_limit`, `409 tag_exists` and `400 adapter_invalid`.
- The crate `prego-cli` on crates.io, an alias of `prego`: the same source and version, the same binary `prego`.
  `tools/publish-prego-cli.sh` publishes it from the release tag. No code change in `prego`.

### Changed

- Release 0.10.0: `prego adapter push` and `prego adapter get`.

## [0.9.0] - 2026-11-08

### Added

- Python packages (registry 1.9.0): `prego setup python [--project NAME]... [--tool uv|poetry|pip] [--print]`
  writes the prego index (`explicit = true`) and `[tool.uv.sources]` to `pyproject.toml` (never a token; without
  `--project`, the projects from the JSON root index), or a Poetry source, or prints the pip line with the
  dependency confusion warning. `prego exec` has a Python mode (`--python`, `--pip`, or automatic for uv, pip,
  python, twine, poetry, pdm and hatch): one Python token in the uv, twine and Poetry variables, and
  `PIP_EXTRA_INDEX_URL` with `--pip`; nothing on stderr. `prego token --python [--url URL]` prints a Python
  token, cached (mode 0600) until 1 minute before it ends, and refuses a URL on another host.
  `prego python publish <file>...` streams wheels and sdists to the upload API and refuses files over 90 MiB
  before the upload. `pypi_host` in the settings file and `PREGO_PYPI_HOST`.
- `prego token --python --url` refuses a plain `http://` URL, except for a loopback host: a token is sent
  only over https.

### Changed

- Release 0.9.0: Python packages (registry 1.9.0).

## [0.8.0] - 2026-11-08

### Added

- `prego env` for Release Variables (registry 1.8.0): `pull`, `push`, `history`, `rollback`, `diff` and `hash`.
  References with 2, 3 and 4 or more segments. `pull --format env|json|flat --out FILE`; the env format
  shell-quotes every value, and `--expect <hash>` exits with 3 and writes nothing if the resolved hash is
  different. `pull` computes the resolved hash again and refuses an answer that does not match it. `push`
  replaces the whole set from `--file`, `--env-file` (strings only), `--set` and `--set-json`, with
  `--if-current`, `--message` and `--level tenant|namespace`. `hash` gives the RFC 8785 hash offline, the
  same as the registry. The help says that Release Variables are not secrets.

### Changed

- Release 0.8.0: `prego env` for Release Variables (registry 1.8.0).
- `serde_json` parses numbers exactly (`float_roundtrip`), so the canonical form of a number is the same as in
  the registry.

## [0.7.0] - 2026-11-07

### Changed

- Release 0.7.0: `prego login`, `prego logout` and `prego status`. A session is named
  `prego-cli/0.7.0 on <address>`.

### Added

- `prego login [--publish] [--no-browser]`: log in with the console sign-in (open the page, confirm the
  code). Read access, or read and publish with `--publish`. It opens a browser on a desktop, not over SSH.
- `prego logout`: ends the session at the STS and deletes it from this computer, also when the STS call
  fails (then it says so). `prego status`: tenant, session, access, end times and the storage; never a token.
- The login session is the last identity source, after workload identity and `PREGO_API_KEY`. `prego exec`
  writes no NETRC file for a login session, and `prego go-auth` keeps no file cache for it: a registry token
  from a session is never written to a file.

## [0.6.0] - 2026-11-06

### Changed

- Release 0.6.0 (GitHub Latest) for the registry 1.4.0 production cut-over: the code of 0.6.0-rc.1. The
  prego-auth realm refusal has a new hint.

## [0.6.0-rc.1] - 2026-11-05

### Added

- `prego setup npm [--scope @acme] [--namespace ns] [--client npm|pnpm|yarn|bun] [--user] [--print]`: writes
  the scope line and a `${PREGO_NPM_TOKEN}` reference, never a token, to `.npmrc` (npm, pnpm; `--user` for
  `~/.npmrc`), `.yarnrc.yml` (Yarn 4) or `bunfig.toml` (Bun). It keeps all other lines, replaces a pasted
  token, and warns on a `registry=` line that points to Prego. It never rewrites YAML or TOML: when a
  scopes section is already there, it prints the lines. The scope defaults to the tenant's only npm scope
  (admin API, `admin:read`).
- `prego setup npm` also prints `prego exec -- npm whoami --registry <URL>` for npm and pnpm: `npm whoami`
  and `npm ping` do not use the scope line.
- `prego npm-env`: prints `export PREGO_NPM_TOKEN='<token>'` for `eval`, and the lifetime on stderr.
- `prego whoami` shows the npm registry URL of the namespace.
- `PREGO_NPM_HOST` for another npm host.
- Tests: live `npm` and `pnpm` install through `prego exec` and `prego token`, and `npm publish` through
  `prego exec`, against a mock registry. CI runs them with pnpm 10.28.0.

### Changed

- Pre-release 0.6.0-rc.1 (GitHub pre-release, not Latest; not on crates.io) with the edge code token URLs:
  registry tokens at `/v1/sts/token/e/<edge code>` and the OCI realm at `/v1/oci/token/e/<edge code>`.
- The tenant's edge code is required for registry tokens: `--edge-code`, `PREGO_EDGE_CODE` or `edge_code` in
  the settings file (or the console's token URL as `--sts-url`). `prego push` takes the realm from the
  `401` challenge of the repository (`GET /v2/<name>/tags/list`), because the `/v2/` challenge names no
  repository and has no edge code. `prego token --scope` uses your own tenant's realm. `prego whoami` shows the token URL.
- `prego exec` also sets `PREGO_NPM_TOKEN` and `PREGO_TOKEN` for the command. The short-lifetime warning
  now says "long Go builds need GOAUTH, see prego setup go. npm, pnpm: run the command again with prego
  exec."

## [0.5.1] - 2026-11-05

### Changed

- Rebuild of 0.5.0 in the new public repository `group-katskill/prego-clients` (fresh history, signed commits).
  No code change.

## [0.5.0] - 2026-11-04

### Added

- `prego token --resource <url>` and `prego whoami --resource <url>`: the token for one registry
  namespace. `prego whoami` shows the token lifetime.

### Changed

- `prego go publish`: a module zip can be at most 300 MiB, compressed and uncompressed (was 500 MiB, Go's own
  limit). The registry has the same cap. A bigger module is refused before any token exchange or upload,
  with the size and the cap in the message. Tests at 300 MiB + 1 byte.
- Token lifetime from the STS (`expires_in`), never assumed to be 15 minutes:
  - `prego go-auth` sends the `GOPROXY` Prego entry as `resource` when there is one namespace, and caches a
    token until its expiry minus `min(60 s, lifetime / 4)` (was 60 s). The cache file holds the lifetime.
  - `prego go publish` sends the namespace as `resource` and gets a new token before a request when the
    current one is no longer fresh, so short tokens do not expire between parts.
  - `prego exec` sends `resource`, prints the token lifetime on stderr, and warns under 10 minutes ("token
    valid for N min; long builds need GOAUTH, see prego setup go"). The netrc file cannot be renewed.
  - `prego oci push` uses the same margin for realm tokens.
  - After a `429` from the STS, the tools wait for `Retry-After` (at most 60 s) and try again at most two
    times.
- Tests with 1-minute tokens, and with 2-second tokens that the mock registry refuses when they are older.
- Version 0.5.0. All crates in this workspace have the same version.

## [0.4.0] - 2026-11-04

### Added

- `prego go publish [<module dir>] [<tag>]`: builds a Go module zip from the git tree of the tag (`git ls-tree`
  and `git cat-file`, never the working directory), with the file rules of `golang.org/x/mod/zip` (vendored
  packages, nested modules, symlinks, file path and case rules, 500 MiB, go.mod 1 MiB) and the root `LICENSE`
  rule of the go command. It checks the module path, the version (tags only, no pseudo-versions) and the major
  version rule, computes the zip h1 and the go.mod h1, and sends `X-Prego-Go-H1` and `X-Prego-Go-Origin`. Up
  to 95 MiB in one `PUT`, else in a chunked session. It fails if the registry's h1 differs. Options
  `--namespace`, `--dir`, `--tag`, `--dry-run` (file list and h1, nothing sent) and `--json`.
- `prego go-auth`: the GOAUTH helper for Go 1.24 and later (`GOAUTH='prego go-auth'`). It gives one registry
  token for the Prego entries of `GOPROXY`, gets a new one after a `401`, and makes no STS call after other
  statuses. The token cache is a 0600 file in a checked 0700 directory under `$XDG_RUNTIME_DIR` or `$TMPDIR`.
- `prego setup go [--prefix <path>]... [--namespace <ns>] [--write]`: the `go env -w` lines for `GOPROXY`,
  `GONOSUMDB` (from `--prefix`, `go_prefixes`, or the admin API with `admin:read`) and `GOAUTH` (added to an
  existing value).
- `prego exec -- <command>`: runs the command with `NETRC` set to a temporary 0600 file with a registry token,
  deleted at the end. For Go before 1.24.
- Tests: h1 and go.mod h1 of fixture modules (root, subdirectory, `/v2`) equal the `Sum` and `GoModSum` of
  Go 1.26.8; a mock Go host checks the uploaded zips; `PREGO_TEST_GO` runs the same check against real Go.

### Changed

- `docs/go-quickstart.md`: a note that after a `SIGKILL` of `prego exec`, the 0600 netrc file can stay in the
  private 0700 cache directory until it is deleted; its token expires after 15 minutes.
- README: the 95 MiB rule for `docker push`, with a `prego oci push` example.
- Version 0.4.0. All crates in this workspace have the same version.

## [0.3.0] - 2026-11-04

### Added

- `prego oci push <input> <image>`: pushes an image from an OCI image layout directory or a `docker save` tar
  file (the old format and the OCI format). Each blob that the repository does not have is sent in parts with
  `Content-Range` (default 64 MiB, `--chunk-size <MiB>`, at least `OCI-Chunk-Min-Length`, at most 95 MiB), so
  layers above the 95 MiB limit of `docker push` work. It resumes from the upload status after a network
  error, a `5xx` or a `416`. It pushes child manifests by digest, then the top manifest by tag. `--from <repo>`
  mounts blobs from another repository of the tenant. Blob digests are checked before any upload. One registry
  token is used for the whole push, and the identity goes only to the Prego token realm.

### Changed

- Version 0.3.0. All crates in this workspace have the same version.

## [0.2.0] - 2026-11-03

### Added

- First version, 0.2.0, with these commands:
  - `prego token`: prints a registry token from the STS. With `--scope` (one or more), gets it from the OCI
    token realm.
  - `prego whoami`: shows the tenant, the identity source, the principal (`sub`, `tid`, read from the token
    without a signature check and marked "not verified"), the time the token is valid, and the Cargo and OCI
    URLs. It never shows a token.
  - `prego setup cargo [--namespace <ns>] [--registry <name>]`: prints the Cargo snippet.
  - `prego setup docker [--write]`: prints the `credHelpers` snippet. With `--write`, changes
    `$DOCKER_CONFIG/config.json` or `~/.docker/config.json`: backup copy first, other keys and their order
    kept, atomic replace, no change if the file is not a JSON object.
- Options `--tenant`, `--sts-url`, `--audience`, `--source`, with the `PREGO_*` and settings-file fallbacks.
- Prebuilt binaries in the `prego-clients-v0.2.0` GitHub release for `x86_64-unknown-linux-musl`,
  `aarch64-unknown-linux-musl` and `aarch64-apple-darwin`, with SHA-256 sums and `install.sh`.

