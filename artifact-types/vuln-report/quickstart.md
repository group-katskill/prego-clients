# Vulnerability reports with `prego vuln`

**From prego 1.8.0 and the registry with ADR-0071.**

A vulnerability report belongs to one SBOM version, and has the namespace, the name and the version of that SBOM. The
first scan makes it. This guide uses the SBOM `acme/default/core@1.4.0` from the [SBOMs quickstart](../sbom/quickstart.md).

## Plans and access

- Trial, Indie, Org and Publisher can upload. Consumer reads through grants.
- Grants use the type "Vulnerability reports" (`ecosystem = vuln-report`) with the actions `read`, `publish` and
  `delete`. Every request also needs `read` on the SBOM (`ecosystem = sbom`). With no grant, Prego answers `404`.

## Scan an SBOM

```sh
grype sbom:core.cdx.json -o json --file grype.json
trivy sbom --format json --output trivy.json core.cdx.json
osv-scanner scan --sbom core.cdx.json --format json > osv.json
```

## Push a scan

```sh
prego vuln push grype.json acme/core@1.4.0
prego vuln push trivy.json acme/core@1.4.0 --format trivy
```

- `prego` finds the format from the file: Grype, Trivy or OSV-Scanner JSON, or a CycloneDX document with
  `vulnerabilities`. `--format grype|trivy|osv-scanner|cyclonedx-vex` names it.
- Prego keeps the file as uploaded and reads the findings. `prego` prints the counts by severity (critical, high,
  medium, low, unknown), the scanner, the advisory database date and the scan time.
- The same file again: no change. A new scan of the same SBOM is a new entry in the time series.

## List and get

```sh
prego vuln list acme                              # the reports of namespace default, with the latest counts
prego vuln list acme/core@1.4.0                   # the scans of one report, newest first
prego vuln get acme/core@1.4.0                    # the latest scan and its findings
prego vuln get acme/core@1.4.0 --severity high,critical
prego vuln get acme/core@1.4.0 --vex-status none  # the findings with no VEX statement
prego vuln get acme/core@1.4.0 --scan vsc_01J... --original --out grype.json   # the scan file as uploaded
```

`--json` gives the registry's JSON. The age of the scan is always shown; a scan older than 30 days is stale.

There is no search across reports by advisory ID yet (for example "every report with CVE-2026-1234"). To find the
SBOMs that have an affected component, search the component: `prego sbom search acme --purl pkg:cargo/time@0.3.20`.

## Attach VEX

```sh
prego vuln vex openvex.json acme/core@1.4.0
```

- OpenVEX or CSAF VEX. The statements match findings by advisory ID (or an alias) and purl.
- A VEX document applies to every scan of the report, also later ones. The newest document wins for one advisory and
  purl. A "not affected" statement removes the finding from the counts after VEX and from the badge; the finding stays
  in the report.

## Errors

| Answer | What it means |
| --- | --- |
| `400 report_format_unsupported` | Not Grype, Trivy or OSV-Scanner JSON, or CycloneDX VEX. |
| `400 report_invalid` | The file does not fit its format. The message has the JSON pointer and the reason. |
| `400 vex_invalid` | Not OpenVEX or CSAF VEX. |
| `403 plan_limit` | The plan has no vulnerability reports, the report is at its VEX count, or the storage limit. |
| `404` | No such report or scan, no grant for it, or no `read` on the SBOM. Prego does not say which. |
| `409 conflict` | The SBOM is pending deletion. |
| `413 upload_too_large` | The file is above 32 MiB. |
| `413 too_many_findings` | The scan has more than 50,000 findings. |

A vulnerability report is informational: it shows what the scanner found. It does not certify that the artifact is
safe.
