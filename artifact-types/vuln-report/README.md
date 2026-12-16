# Vulnerability reports

## What it is

A vulnerability report holds what a scanner found in the components of one SBOM version: advisory IDs (CVE or GHSA),
severities, the affected components and the fixed versions where known. A report is a **time series of scans**,
newest first, because the same SBOM gets new findings when new advisories are published. Each scan keeps the scanner
and its version, the advisory database and its date, and the scan time. The age is always shown next to the result,
and a scan older than 30 days is marked stale. The console shows a "CVE" badge with the counts on the subject version
of the SBOM.

**A vulnerability report is informational.** Prego shows what a scanner found. It does not certify that an artifact
is safe.

Standards that reports use:

| Subject | Standard | Steward |
| --- | --- | --- |
| CVE | [CVE identifiers](https://www.cve.org/) | The CVE Program (operated by MITRE, sponsored by CISA) |
| OSV | [OSV schema](https://ossf.github.io/osv-schema/) | OpenSSF, a Linux Foundation project |
| CycloneDX VEX | [ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/) | OWASP Foundation; standardized by Ecma International TC54 |
| OpenVEX | [OpenVEX specification](https://github.com/openvex/spec) | OpenSSF |
| CSAF VEX | [CSAF 2.0](https://docs.oasis-open.org/csaf/csaf/v2.0/) | OASIS Open |

Scan inputs: Grype JSON, Trivy JSON, OSV-Scanner JSON, and CycloneDX VEX (a CycloneDX 1.4 to 1.7 document with
`vulnerabilities`). Prego keeps the file as uploaded and reads its findings.

VEX documents (OpenVEX or CSAF VEX) say if a product is affected by an advisory. A VEX document applies to every scan
of the report, also later ones. A "not affected" statement removes the finding from the badge count; the finding stays
in the report with its VEX status.

**Plans:** Trial, Indie, Org and Publisher can upload. Consumer reads through grants. One scan file or VEX document is
at most 32 MiB. Reports count toward the tenant's storage. Grants use the type "Vulnerability reports" (`ecosystem =
vuln-report`); every report read also needs `read` on its SBOM.

## Start

- [Vulnerability reports quickstart](quickstart.md): push a scan, list, get the findings, attach VEX, and the errors.
- [Vulnerability reports](../../README.md#sboms-and-vulnerability-reports) in the root README.

## Examples

- [`examples/grype.json`](examples/grype.json): Grype output (`grype sbom:core.cdx.json -o json`).
- [`examples/trivy.json`](examples/trivy.json): Trivy output (`trivy sbom --format json core.cdx.json`).
- [`examples/osv-scanner.json`](examples/osv-scanner.json): OSV-Scanner output (`osv-scanner scan --sbom
  core.cdx.json --format json`).
- [`examples/openvex.json`](examples/openvex.json): an OpenVEX document with a "not affected" statement.
- [`../sbom/examples/github-sbom-and-scan.yml`](../sbom/examples/github-sbom-and-scan.yml): a GitHub Actions job that
  makes an SBOM with Syft, scans it with Grype, and pushes both to Prego.

The component names, versions and advisory IDs in the examples are samples, not real findings.
