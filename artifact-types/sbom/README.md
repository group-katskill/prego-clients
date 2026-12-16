# SBOMs

## What it is

An SBOM (software bill of materials) lists the components of one artifact: their names, versions, package URLs
(purls), hashes and licences. Prego stores an SBOM as a version of an SBOM name, and links it to its **subject**: a
package version of any Prego type (for example `cargo:default/core@1.4.0`) or a digest (`sha256:...`) of an OCI
manifest, a build file or another file. The console shows an "SBOM" badge on the subject version.

Prego accepts two standard formats, in JSON:

| Format | Standard | Steward | Versions that Prego accepts |
| --- | --- | --- | --- |
| [CycloneDX](https://cyclonedx.org/) | [ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/) | OWASP Foundation; standardized by Ecma International TC54 | 1.4, 1.5, 1.6 and 1.7 |
| [SPDX](https://spdx.dev/) | ISO/IEC 5962:2021 | The Linux Foundation | 2.3 |

- Prego checks each SBOM against the JSON schema of its declared version at upload, and refuses a document that does
  not validate. XML, SPDX tag-value, SPDX 2.2 or older, and SPDX 3.0 (JSON-LD) are refused. `prego sbom push` refuses
  them before the upload.
- `prego sbom push --oci <image>` attaches an SBOM to an OCI image as a referrer. Prego indexes it as an SBOM
  version of that image, and keeps the bytes in the OCI registry only.
- An SBOM version is immutable. A new build means a new SBOM version.
- Prego reads the component list, so you can search a component (a purl or a name) across the SBOMs of the tenant.
- Each upload has a publish attestation (who, from which CI run).

The vulnerability reports of an SBOM are a separate type: [Vulnerability reports](../vuln-report/).

**Plans:** Trial, Indie, Org and Publisher can upload. Consumer reads through grants. One SBOM is at most 32 MiB.
SBOMs count toward the tenant's storage. Grants use the type "SBOMs" (`ecosystem = sbom`).

## Start

- [SBOMs quickstart](quickstart.md): push (also as an OCI referrer), list, get, pull, search, badges, and the errors.
- [SBOMs](../../README.md#sboms-and-vulnerability-reports) in the root README.

## Examples

- [`examples/syft-cyclonedx.json`](examples/syft-cyclonedx.json): a CycloneDX 1.6 SBOM as Syft writes it
  (`syft <source> -o cyclonedx-json`).
- [`examples/syft-spdx.json`](examples/syft-spdx.json): an SPDX 2.3 SBOM as Syft writes it (`syft <source> -o
  spdx-json`).
- [`examples/github-sbom-and-scan.yml`](examples/github-sbom-and-scan.yml): a GitHub Actions job that makes an SBOM
  with Syft, scans it with Grype, and pushes both to Prego.

The component names, versions and advisory IDs in the examples are samples, not real findings.
