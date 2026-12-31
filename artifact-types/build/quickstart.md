# Build artifacts with `prego build`

**From prego 1.5.0 and the registry with ADR-0066.**

A build stream is a name in a namespace, for example `api-cli` or `api-test-reports`. The first build makes it. A
build is one upload of 1 to 32 files. This guide uses tenant `acme`, namespace `ci` and the stream `api-cli`.
Replace them with your own.

## Plans and access

- Trial, Indie, Org and Publisher can upload. Consumer reads through grants.
- Grants use the type "Build artifacts" (`ecosystem = build`) with the actions `read`, `publish` and `delete`. An
  `any` grant also matches. With no grant, Prego answers as if the stream does not exist (`404`).
- CI identities (GitHub Actions, GitLab CI) and SPIFFE workloads can upload. People (`prego login`) and API keys can
  upload only when a tenant admin turns on "Allow uploads by people and API keys" for the namespace.

## Push a build

```sh
prego build push acme/ci/api-cli dist/api-cli-linux-amd64.tar.gz dist/SHA256SUMS
prego build push acme/ci/api-cli dist/* --promote "$TAG" --release-url "$RELEASE_URL"
prego build push acme/ci/api-test-reports reports/junit.xml --expires-in 7
```

- `prego` computes the sha256 of each file first and sends the files in parts of at most 95 MiB. Prego computes the
  sha256 again. When a file changed during the upload, Prego refuses it and `prego` cancels the upload; nothing is
  stored.
- File names: 1 to 128 characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, `+` and `-`, not starting with `.`. Two files
  with the same name are refused. Put a folder in an archive first.
- The build expires after the namespace window. `--expires-in <days>` asks for fewer days (at least 3), never more.
- `--promote <label>` keeps the build with that label at once (a release). `--release-url` adds a link to the forge
  release (`https://`, at most 2,048 characters). Prego does not fetch it.
- `prego build push` prints the build ID on stdout.

## Get a build

```sh
prego build get acme/ci/api-cli bld_01J...                     # by ID
prego build get acme/ci/api-cli --commit "$GITHUB_SHA" --out dist
prego build get acme/ci/api-cli --run 456
prego build get acme/ci/api-cli --label v1.4.0
prego build get acme/ci/api-cli --latest --ref refs/heads/main
```

- `get` writes the files to a folder (`--out`, default `.`) and checks the sha256 of each file against the build's
  file list. It does not replace a file that exists. `--no-verify` turns the check off.
- Prego gives each file through a storage link that lasts 60 seconds. `prego` follows it without the token.

## Check a build without a download

From prego 1.9.0. `show` takes the same selectors as `get`, and downloads nothing.

```sh
prego build show acme/ci/api-cli --label v1.4.0
prego build show acme/ci/api-cli --commit "$GITHUB_SHA" --json
```

It prints the build ID, the label and the promoted state (or the expiry), the level, commit, ref, run, the
attestation ID, and the sha256, size and name of each file. `--json` prints the answer of Prego as it is.

| Exit code | What it means |
| --- | --- |
| `0` | The build is there. |
| `3` | No build matches, or you have no grant for the stream. Prego does not say which. |
| `1` | Another error (usage, token, network, or another answer from Prego). |

A release job can skip a push that is already there:

```sh
set +e
prego build show acme/ci/api-cli --label "$TAG" > /dev/null
rc=$?
set -e
case $rc in
  0) echo "build $TAG is already there" ;;
  3) prego build push acme/ci/api-cli dist/* --promote "$TAG" --release-url "$RELEASE_URL" ;;
  *) exit $rc ;;
esac
```

## List and promote

```sh
prego build list acme/ci/api-cli --promoted
prego build list acme/ci/api-cli --commit 9f2c1ab --json
prego build promote acme/ci/api-cli bld_01J... v1.4.0
prego build promote acme/ci/api-cli v1.4.0 --commit "$GITHUB_SHA"
```

A promote is one-way. A label is unique in the stream and does not move. In the console, "Keep" is the same as
promote.

## Verify a build

`prego verify` checks the signed attestations of a build: the publish attestation (written at the push) and the
promote attestation (written when the build got its label). It downloads each file, computes its sha256 in memory
(nothing is written to disk) and compares it with the attestation.

```sh
prego verify build:acme/ci/api-cli@bld_01J...                        # publish attestation, by build ID
prego verify build:acme/ci/api-cli --label v1.4.0                    # by label (from prego 1.10.0)
prego verify build:acme/ci/api-cli --label v1.4.0 --kind promote --level ci_source
```

- `--label` finds the build ID first and prints it (`label v1.4.0 is build bld_...`). Give `@<build-id>` or
  `--label`, not both. A label that does not exist, or a stream that you have no grant for, exits with `2`.
- Exit codes: `0` verified; `1` a signature, version, digest or policy mismatch; `3` no attestation; `2` a usage or
  network error.

## Errors

| Message | What to do |
| --- | --- |
| `403 forbidden: uploads by people and API keys are off` | Upload from CI, or ask a tenant admin to allow uploads by people and API keys for the namespace. |
| `413 file_too_large` | The file is larger than the plan allows. |
| `403 plan_limit` | The tenant's storage is full, or it has 20 open uploads. Add a storage pack, or delete builds. |
| `409 conflict` (label) | The label exists in the stream, or the build already has another label. |
| `422 digest_mismatch` | The file changed during the upload. Upload it again. |
| `not found, or you have no grant for it` | Ask an admin of the tenant for a grant on type Build artifacts. |
