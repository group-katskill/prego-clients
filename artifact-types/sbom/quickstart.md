# SBOMs with `prego sbom`

**From prego 1.8.0 and the registry with ADR-0071.**

An SBOM name is a name in a namespace, for example `core`. The first upload makes it. Each upload is a version with
a label (SemVer such as `1.4.0`, or a free label such as `2026.12.16+b7`). This guide uses tenant `acme`, namespace
`default` and the SBOM `core`. Replace them with your own.

## Plans and access

- Trial, Indie, Org and Publisher can upload. Consumer reads through grants.
- Grants use the type "SBOMs" (`ecosystem = sbom`) with the actions `read`, `publish` and `delete`. An `any` grant
  also matches. With no grant, Prego answers as if the SBOM does not exist (`404`).

## Limits

| Limit | Trial | Indie | Org | Publisher | Over the limit |
| --- | --- | --- | --- | --- | --- |
| SBOM versions per tenant (live and pending) | 1,000 | 500 | 5,000 | 20,000 | `403 plan_limit` |
| Component index rows per tenant | 50,000 | 25,000 | 200,000 | 500,000 | stored, `components_indexed: false` |
| Component index rows per SBOM | 20,000 | 20,000 | 20,000 | 20,000 | stored, `components_indexed: false` |
| One SBOM | 32 MiB | 32 MiB | 32 MiB | 32 MiB | `413 upload_too_large` |

Consumer has no own SBOMs. Over a component index limit, Prego stores and checks the SBOM and never refuses it, but
the component search does not find its components. The storage limit of the tenant also applies (`403 plan_limit`).

## Make an SBOM

```sh
syft dir:. -o cyclonedx-json=core.cdx.json           # Syft, CycloneDX JSON
syft dir:. -o spdx-json=core.spdx.json               # Syft, SPDX 2.3 JSON
trivy fs --format cyclonedx --output core.cdx.json . # Trivy, CycloneDX JSON
```

## Push an SBOM

```sh
prego sbom push core.cdx.json acme/core@1.4.0 --subject cargo:default/core@1.4.0
prego sbom push image.cdx.json acme/web@1.4.0 --subject oci:default/web@1.4.0
prego sbom push app.spdx.json acme/app@2026.12.16 --subject sha256:<64 hex>
```

- `--subject` is what the SBOM describes: `<type>:<namespace>/<name>@<version>` in the same tenant (types `cargo`,
  `oci`, `npm`, `go`, `python`, `build`, `apispec` and the others), or `sha256:<64 lowercase hex>`. For `oci`, the
  name is the repository and the version is a tag. Prego does not check that the subject exists, because in CI the
  SBOM can come before the package.
- `prego` checks the format first: CycloneDX JSON 1.4 to 1.7 or SPDX JSON 2.3. Then Prego checks the document against
  its JSON schema.
- The same label with the same bytes and subject again: no change. The label with other bytes or another subject:
  `409 conflict`. A label is never used again, also after a delete.
- `-` as the file reads the SBOM from stdin.

## Attach an SBOM to an image (OCI referrer)

```sh
syft acme/apps/web:1.4.0 -o cyclonedx-json=web.cdx.json
prego sbom push web.cdx.json --oci acme/apps/web:1.4.0          # or --oci acme/apps/web@sha256:<64 hex>
```

- `prego` writes the SBOM into the image's repository as an OCI referrer (OCI image and distribution specifications
  1.1): one layer with the SBOM, artifact type `application/vnd.cyclonedx+json` or `application/spdx+json`, and the
  image manifest as its `subject`. Tools that read referrers (for example `oras discover`) find it.
- Prego indexes the referrer as an SBOM version: namespace and name from the repository (`/` becomes `.`), version
  `oci-<first 16 hex of the referrer digest>`, subject `sha256:<image digest>`. The bytes stay in the OCI registry.
  `prego` reads the version back and prints it, for example `acme/apps/web@oci-3f2a9c1e5b7d4a60: indexed`.
- You need push on the repository, and a plan with SBOMs. The push is never refused because of the SBOM: if Prego
  cannot index it (plan, limits, schema), the referrer stays and `prego` says that it is not indexed.
- The same SBOM and the same image again give the same referrer: no change.
- A delete of the image manifest or of the repository also deletes the SBOM version; a restore brings it back.

## List, get and pull

```sh
prego sbom list acme                                  # the SBOM names in namespace default
prego sbom list acme/default/core                     # the versions of core, newest first
prego sbom list acme --subject cargo:default/core@1.4.0   # the SBOM versions of a subject
prego sbom get acme/core                              # the newest version: subject, format, sha256, components
prego sbom get acme/core@1.4.0 --components           # its components
prego sbom get acme/core@1.4.0 --purl pkg:cargo/time  # the components with this purl (any version)
prego sbom pull acme/core@1.4.0 --out core.cdx.json   # the document as uploaded, checked against its sha256
```

`--json` gives the registry's JSON for `list`, `get` and `search`.

## Badges: the state of a release in one line

```sh
prego sbom badge acme cargo:default/core@1.4.0 oci:default/web@1.4.0
# cargo:default/core@1.4.0  SBOM acme/default/core@1.4.0  CVE critical 0, high 2, medium 5, low 1, unknown 0 (scanned 3 days ago)
# oci:default/web@1.4.0  no SBOM  no CVE scan
```

- For each subject: the newest SBOM version that you can read, and the counts after VEX of the latest scan of its
  vulnerability report, with the scan age. A scan older than 30 days is marked stale.
- A record that you cannot read shows as "no SBOM" or "no CVE scan": a badge never shows that a hidden record
  exists. `--json` gives the registry's answers.

## Search a component

```sh
prego sbom search acme --purl pkg:cargo/time@0.3.20   # one version
prego sbom search acme --purl pkg:npm/lodash          # any version
prego sbom search acme --name openssl              # an exact component name
```

`--name` is the exact name of a component: the name of a component with no purl, or the last part of its purl
(`--name core` finds `pkg:npm/%40babel/core`).

The search finds only the SBOMs that you can read. When a tenant or an SBOM is over its component index limit, Prego
stores the SBOM and checks it, but the search does not find its components (`components_indexed: false`).
`prego sbom get --components` still lists them.

## Errors

| Answer | What it means |
| --- | --- |
| `400 sbom_format_unsupported` | Not CycloneDX JSON 1.4 to 1.7 or SPDX JSON 2.3. `prego` refuses most of these before the upload. |
| `400 sbom_invalid` | The SBOM fails the schema of its version. The message has the JSON pointer and the reason. |
| `400 invalid_field` | A bad subject, version or purl. |
| `403 plan_limit` | The plan has no SBOMs, or the tenant is at its SBOM count or its storage limit. |
| `404` | No such SBOM, or no grant for it. Prego does not say which. |
| `409 conflict` | The version label has other bytes or another subject, was used before, or is pending deletion. |
| `413 upload_too_large` | The SBOM is above 32 MiB. |
