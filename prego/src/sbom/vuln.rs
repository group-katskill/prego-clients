//! `prego vuln`: vulnerability reports (ADR-0071 section 4, api.md section 17.5). A report belongs to one SBOM
//! version, at `/v1/vuln/<tenant>/<namespace>/<name>/<sbom_version>`. Its scans are uploads of scanner output
//! (Grype, Trivy, OSV-Scanner JSON or CycloneDX VEX); VEX documents (OpenVEX or CSAF VEX) set the status of
//! findings.
//!
//! A report is informational: Prego shows what a scanner found. It does not certify that an artifact is safe.

use std::io::Write as _;

use prego_auth::http::Body;
use prego_auth::Env;
use serde_json::Value;

use super::{bare_hex, document_text, hex_sha256, pages, read_document, SbomRef, MAX_DOCUMENT};
use crate::env::{query, text};
use crate::snippet::{api_error, parse_json, seg, Api};

/// The scan input formats (api.md section 17.5).
pub const SCAN_FORMATS: [&str; 4] = ["grype", "trivy", "osv-scanner", "cyclonedx-vex"];

/// The VEX statuses of a finding.
pub const VEX_STATUSES: [&str; 4] = ["not_affected", "affected", "fixed", "under_investigation"];

/// The severities, from the highest.
pub const SEVERITIES: [&str; 5] = ["critical", "high", "medium", "low", "unknown"];

/// The liability line (ADR-0051) for every report answer that prego prints.
pub const INFORMATIONAL: &str =
    "This report is informational: it shows what the scanner found. It does not \
                                 certify that the artifact is safe.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VulnCommand {
    Push {
        file: String,
        reference: String,
        format: Option<String>,
    },
    /// The reports of a namespace, or the scans of one report.
    List {
        scope: String,
        json: bool,
    },
    Get {
        reference: String,
        scan: Option<String>,
        severity: Option<String>,
        vex_status: Option<String>,
        original: bool,
        out: Option<String>,
        json: bool,
    },
    Vex {
        file: String,
        reference: String,
    },
}

/// A `--format` value.
pub fn check_format(f: &str) -> Result<(), String> {
    if SCAN_FORMATS.contains(&f) {
        Ok(())
    } else {
        Err(format!(
            "--format `{f}`: use one of {}",
            SCAN_FORMATS.join(", ")
        ))
    }
}

/// A `--severity` value: a comma list of severities.
pub fn check_severity(s: &str) -> Result<(), String> {
    if !s.is_empty() && s.split(',').all(|x| SEVERITIES.contains(&x)) {
        Ok(())
    } else {
        Err(format!(
            "--severity `{s}`: use a comma list of {}",
            SEVERITIES.join(", ")
        ))
    }
}

/// A `--vex-status` value: `none` or a VEX status.
pub fn check_vex_status(s: &str) -> Result<(), String> {
    if s == "none" || VEX_STATUSES.contains(&s) {
        Ok(())
    } else {
        Err(format!(
            "--vex-status `{s}`: use none, {}",
            VEX_STATUSES.join(", ")
        ))
    }
}

/// A scan ID: `vsc_` and a ULID.
pub fn check_scan_id(s: &str) -> Result<(), String> {
    let ok = s
        .strip_prefix("vsc_")
        .is_some_and(|u| !u.is_empty() && u.bytes().all(|b| b.is_ascii_alphanumeric()));
    if ok {
        Ok(())
    } else {
        Err(format!("--scan `{s}`: a scan ID is vsc_<id>"))
    }
}

/// The scan format that a document looks like, if the client can tell. The registry makes the final decision.
pub fn detect_scan(body: &[u8]) -> Result<Option<&'static str>, String> {
    let text = document_text(body, "scan file")?;
    let v: Value = serde_json::from_str(text.trim_start())
        .map_err(|e| format!("the scan file is not valid JSON: {e}"))?;
    if !v.is_object() {
        return Err("the scan file is not a JSON object".into());
    }
    if v.get("matches").is_some() && v.get("descriptor").is_some() {
        return Ok(Some("grype"));
    }
    if v.get("SchemaVersion").is_some()
        && (v.get("Results").is_some() || v.get("ArtifactName").is_some())
    {
        return Ok(Some("trivy"));
    }
    if v["results"].is_array()
        && v["results"]
            .as_array()
            .is_some_and(|r| r.iter().all(|x| x.get("packages").is_some()))
    {
        return Ok(Some("osv-scanner"));
    }
    if v.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX")
        && v.get("vulnerabilities").is_some()
    {
        return Ok(Some("cyclonedx-vex"));
    }
    Ok(None)
}

/// `openvex` or `csaf`, if the document looks like one.
pub fn detect_vex(body: &[u8]) -> Result<&'static str, String> {
    let text = document_text(body, "VEX document")?;
    let v: Value = serde_json::from_str(text.trim_start())
        .map_err(|e| format!("the VEX document is not valid JSON: {e}"))?;
    let context = v.get("@context").and_then(Value::as_str).unwrap_or("");
    if context.starts_with("https://openvex.dev/ns") {
        return Ok("openvex");
    }
    if v.pointer("/document/category").and_then(Value::as_str) == Some("csaf_vex") {
        return Ok("csaf");
    }
    Err(
        "this is not an OpenVEX document (`@context` https://openvex.dev/ns/...) or a CSAF VEX document \
         (`document.category` csaf_vex)"
            .into(),
    )
}

fn api(globals: &[&str], tenant: &str, env: &dyn Env) -> Result<Api, String> {
    Api::with_prefix(globals, tenant, env, "vuln")
}

/// `<tenant>/<namespace>/<name>/<sbom_version>` encoded.
fn report_path(r: &SbomRef, version: &str) -> String {
    format!("{}/{}", r.path(), seg(version))
}

pub fn run(globals: &[&str], command: &VulnCommand, env: &dyn Env) -> Result<(), String> {
    match command {
        VulnCommand::Push {
            file,
            reference,
            format,
        } => {
            let r = SbomRef::parse(reference)?;
            let version = r.need_version("vuln push", "SBOM version")?;
            if let Some(f) = format {
                check_format(f).map_err(|e| format!("prego vuln push: {e}"))?;
            }
            let body = read_document(file)?;
            let detected = detect_scan(&body)
                .map_err(|e| format!("prego vuln push: {file}: {e}. Nothing was sent."))?;
            if format.is_none() && detected.is_none() {
                return Err(format!(
                    "prego vuln push: {file}: prego cannot tell the format. Give --format {} (Grype, Trivy and \
                     OSV-Scanner JSON output, or a CycloneDX document with vulnerabilities). Nothing was sent.",
                    SCAN_FORMATS.join("|")
                ));
            }
            push(
                &api(globals, &r.tenant, env)?,
                &r,
                &version,
                format.as_deref(),
                &body,
            )
        }
        VulnCommand::List { scope, json } => {
            if scope.contains('@') {
                let r = SbomRef::parse(scope)?;
                let version = r.need_version("vuln list", "SBOM version")?;
                scans(&api(globals, &r.tenant, env)?, &r, &version, *json)
            } else {
                let (tenant, namespace) = crate::snippet::reference::parse_scope(scope)?;
                reports(&api(globals, &tenant, env)?, &tenant, &namespace, *json)
            }
        }
        VulnCommand::Get {
            reference,
            scan,
            severity,
            vex_status,
            original,
            out,
            json,
        } => {
            let r = SbomRef::parse(reference)?;
            let version = r.need_version("vuln get", "SBOM version")?;
            let api = api(globals, &r.tenant, env)?;
            let scan_item = get_scan(&api, &r, &version, scan.as_deref())?;
            let id = scan_item["id"]
                .as_str()
                .ok_or_else(|| format!("prego: {}@{version}: the scan has no id", r.long()))?
                .to_string();
            if *original {
                let body = original_file(&api, &r, &version, &id)?;
                match out {
                    Some(path) => crate::snippet::write_bytes_atomic(path, &body)?,
                    None => std::io::stdout()
                        .write_all(&body)
                        .map_err(|e| format!("prego: stdout: {e}"))?,
                }
                eprintln!("{}@{version} {id} sha256:{}", r.long(), hex_sha256(&body));
                return Ok(());
            }
            findings(
                &api,
                &r,
                &version,
                &scan_item,
                &id,
                severity.as_deref(),
                vex_status.as_deref(),
                *json,
            )
        }
        VulnCommand::Vex { file, reference } => {
            let r = SbomRef::parse(reference)?;
            let version = r.need_version("vuln vex", "SBOM version")?;
            let body = read_document(file)?;
            detect_vex(&body)
                .map_err(|e| format!("prego vuln vex: {file}: {e}. Nothing was sent."))?;
            vex(&api(globals, &r.tenant, env)?, &r, &version, &body)
        }
    }
}

fn counts(c: &Value) -> String {
    SEVERITIES
        .iter()
        .map(|s| format!("{s} {}", c[*s].as_u64().unwrap_or(0)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The summary lines of a scan item.
pub fn scan_text(what: &str, s: &Value) -> String {
    let db = match &s["advisory_db"] {
        Value::Null => "database date unknown".to_string(),
        d => format!("{} built {}", text(&d["name"]), text(&d["built_at"])),
    };
    let age = if s["stale"] == true {
        format!("{} days old, stale", text(&s["age_days"]))
    } else {
        format!("{} days old", text(&s["age_days"]))
    };
    let when = if s["scanned_at_source"] == "upload" {
        format!(
            "{} (upload time, the file has none)",
            text(&s["scanned_at"])
        )
    } else {
        text(&s["scanned_at"])
    };
    let mut out = format!(
        "{what}: scan {} ({} {}, {db})\n  scanned {when}, {age}\n  CVE: {}\n",
        text(&s["id"]),
        text(&s["scanner"]["name"]),
        text(&s["scanner"]["version"]),
        counts(&s["counts"])
    );
    if s["counts_after_vex"] != s["counts"] && s["counts_after_vex"].is_object() {
        out.push_str(&format!(
            "  CVE after VEX: {}\n",
            counts(&s["counts_after_vex"])
        ));
    }
    out
}

fn push(
    api: &Api,
    r: &SbomRef,
    version: &str,
    format: Option<&str>,
    body: &[u8],
) -> Result<(), String> {
    let mut path = format!("{}/scans", report_path(r, version));
    if let Some(f) = format {
        path = format!("{path}?{}", query(&[("format", f.to_string())]));
    }
    let what = format!("{}@{version}", r.long());
    let res = api.send("POST", &path, Some("application/json"), Body::Bytes(body))?;
    if !(200..300).contains(&res.status) {
        return Err(api_error(&res, &what));
    }
    let s = parse_json(res.body.as_bytes(), &what)?;
    let local = hex_sha256(body);
    let remote = bare_hex(s["sha256"].as_str().unwrap_or(""));
    if remote != local {
        return Err(format!(
            "prego: {what}: the registry sha256 {remote} is not the sha256 of the file ({local})"
        ));
    }
    if res.status == 200 {
        println!(
            "{what}: no change, this file is scan {} already",
            text(&s["id"])
        );
    }
    print!("{}", scan_text(&what, &s));
    println!("{INFORMATIONAL}");
    Ok(())
}

fn reports(api: &Api, tenant: &str, namespace: &str, json: bool) -> Result<(), String> {
    let what = format!("{tenant}/{namespace}");
    let mut all = Vec::new();
    pages(
        api,
        &format!("{}/{}", seg(tenant), seg(namespace)),
        &[],
        "after",
        100,
        &what,
        |i| all.push(i.clone()),
    )?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no vulnerability reports that you can read");
    }
    for i in &all {
        let name = format!("{what}/{}@{}", text(&i["name"]), text(&i["sbom_version"]));
        let l = &i["latest"];
        if l.is_null() {
            println!("{name}  no scan");
        } else {
            println!(
                "{name}  CVE: {}  scanned {}{}",
                counts(&l["counts_after_vex"]),
                text(&l["scanned_at"]),
                if l["stale"] == true { " (stale)" } else { "" }
            );
        }
    }
    Ok(())
}

fn scans(api: &Api, r: &SbomRef, version: &str, json: bool) -> Result<(), String> {
    let what = format!("{}@{version}", r.long());
    let mut all = Vec::new();
    pages(
        api,
        &format!("{}/scans", report_path(r, version)),
        &[],
        "before",
        100,
        &what,
        |i| all.push(i.clone()),
    )?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no scans");
    }
    for s in &all {
        println!(
            "{}  {} {}  scanned {}{}  CVE: {}",
            text(&s["id"]),
            text(&s["scanner"]["name"]),
            text(&s["scanner"]["version"]),
            text(&s["scanned_at"]),
            if s["stale"] == true { " (stale)" } else { "" },
            counts(&s["counts_after_vex"])
        );
    }
    Ok(())
}

/// The scan item: the latest scan, or the scan with this ID.
fn get_scan(api: &Api, r: &SbomRef, version: &str, scan: Option<&str>) -> Result<Value, String> {
    let what = format!("{}@{version}", r.long());
    let path = match scan {
        Some(id) => format!("{}/scans/{}", report_path(r, version), seg(id)),
        None => format!("{}/scans/latest", report_path(r, version)),
    };
    let res = api.get_json(&path, &what);
    match (res, scan) {
        (Ok((_, s)), _) => Ok(s),
        (Err(e), None) if e.contains("not found") => Err(format!(
            "{e} (a report with no scan is not found too: push one with prego vuln push)"
        )),
        (Err(e), _) => Err(e),
    }
}

fn original_file(api: &Api, r: &SbomRef, version: &str, id: &str) -> Result<Vec<u8>, String> {
    let what = format!("{}@{version} {id}", r.long());
    let (res, body) = api.get_bytes(
        &format!("{}/scans/{}/original", report_path(r, version), seg(id)),
        "application/json",
        MAX_DOCUMENT as u64,
    )?;
    if res.status != 200 {
        return Err(api_error(&res, &what));
    }
    if let Some(h) = res.header("x-prego-sha256") {
        let local = hex_sha256(&body);
        if bare_hex(h) != local {
            return Err(format!(
                "prego: {what}: the file has the sha256 {local}, not {} (X-Prego-Sha256). Nothing was written",
                bare_hex(h)
            ));
        }
    }
    Ok(body)
}

#[allow(clippy::too_many_arguments)]
fn findings(
    api: &Api,
    r: &SbomRef,
    version: &str,
    scan: &Value,
    id: &str,
    severity: Option<&str>,
    vex_status: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let what = format!("{}@{version}", r.long());
    let mut extra: Vec<(&str, String)> = Vec::new();
    if let Some(s) = severity {
        extra.push(("severity", s.to_string()));
    }
    if let Some(v) = vex_status {
        extra.push(("vex", v.to_string()));
    }
    let mut all = Vec::new();
    pages(
        api,
        &format!("{}/scans/{}/findings", report_path(r, version), seg(id)),
        &extra,
        "after",
        100,
        &what,
        |f| all.push(f.clone()),
    )?;
    if json {
        println!(
            "{:#}",
            serde_json::json!({"scan": scan, "findings": all, "informational": true})
        );
        return Ok(());
    }
    print!("{}", scan_text(&what, scan));
    for f in &all {
        let c = &f["component"];
        let fixed = match f["fixed_version"].as_str() {
            Some(v) => format!("fixed in {v}"),
            None => "no fix".into(),
        };
        let vex = match (f["vex"]["status"].as_str(), f["vex_source"].as_str()) {
            (Some(s), Some("scan")) => format!("  VEX {s} (in the scan file)"),
            (Some(s), _) => format!("  VEX {s}"),
            (None, _) => String::new(),
        };
        println!(
            "  {:<8} {}  {}@{}  {fixed}{vex}",
            text(&f["severity"]),
            text(&f["advisory_id"]),
            text(&c["name"]),
            text(&c["version"])
        );
    }
    if all.is_empty() {
        println!("  no findings match");
    }
    println!("{INFORMATIONAL}");
    Ok(())
}

fn vex(api: &Api, r: &SbomRef, version: &str, body: &[u8]) -> Result<(), String> {
    let what = format!("{}@{version}", r.long());
    let res = api.send(
        "POST",
        &format!("{}/vex", report_path(r, version)),
        Some("application/json"),
        Body::Bytes(body),
    )?;
    if !(200..300).contains(&res.status) {
        return Err(api_error(&res, &what));
    }
    let v = parse_json(res.body.as_bytes(), &what)?;
    println!(
        "{what}: VEX {} ({}, statements: {}, findings matched: {}). It applies to every scan of the report",
        text(&v["id"]),
        text(&v["format"]),
        text(&v["statement_count"]),
        text(&v["matched_findings"])
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn options() {
        assert!(check_format("grype").is_ok());
        assert!(check_format("sarif").is_err());
        assert!(check_severity("high,critical").is_ok());
        assert!(check_severity("high,").is_err());
        assert!(check_severity("severe").is_err());
        assert!(check_vex_status("none").is_ok());
        assert!(check_vex_status("not_affected").is_ok());
        assert!(check_vex_status("maybe").is_err());
        assert!(check_scan_id("vsc_01JF").is_ok());
        assert!(check_scan_id("vrp_01JF").is_err());
        assert!(check_scan_id("vsc_").is_err());
    }

    #[test]
    fn scan_formats() {
        let cases = [
            (
                json!({"matches": [], "descriptor": {"name": "grype"}}),
                Some("grype"),
            ),
            (
                json!({"SchemaVersion": 2, "ArtifactName": "x", "Results": []}),
                Some("trivy"),
            ),
            (
                json!({"results": [{"source": {}, "packages": []}]}),
                Some("osv-scanner"),
            ),
            (
                json!({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": []}),
                Some("cyclonedx-vex"),
            ),
            (
                json!({"bomFormat": "CycloneDX", "specVersion": "1.6"}),
                None,
            ),
            (json!({"other": 1}), None),
        ];
        for (doc, want) in cases {
            assert_eq!(
                detect_scan(doc.to_string().as_bytes()).unwrap(),
                want,
                "{doc}"
            );
        }
        assert!(detect_scan(b"[1]")
            .unwrap_err()
            .contains("not a JSON object"));
        assert!(detect_scan(b"nope").unwrap_err().contains("not valid JSON"));
    }

    #[test]
    fn vex_formats() {
        let openvex = json!({"@context": "https://openvex.dev/ns/v0.2.0", "statements": []});
        assert_eq!(
            detect_vex(openvex.to_string().as_bytes()).unwrap(),
            "openvex"
        );
        let csaf = json!({"document": {"category": "csaf_vex"}, "vulnerabilities": []});
        assert_eq!(detect_vex(csaf.to_string().as_bytes()).unwrap(), "csaf");
        let other = json!({"document": {"category": "csaf_base"}});
        assert!(detect_vex(other.to_string().as_bytes()).is_err());
    }

    #[test]
    fn scan_summary() {
        let s = json!({"id": "vsc_1", "scanner": {"name": "grype", "version": "0.86.1"},
            "advisory_db": null, "scanned_at": "2026-12-16T10:00:00Z", "scanned_at_source": "upload",
            "age_days": 40, "stale": true,
            "counts": {"critical": 1, "high": 2, "medium": 0, "low": 0, "unknown": 0},
            "counts_after_vex": {"critical": 0, "high": 2, "medium": 0, "low": 0, "unknown": 0}});
        let t = scan_text("acme/default/core@1.4.0", &s);
        assert!(
            t.contains("scan vsc_1 (grype 0.86.1, database date unknown)"),
            "{t}"
        );
        assert!(
            t.contains("(upload time, the file has none), 40 days old, stale"),
            "{t}"
        );
        assert!(
            t.contains("CVE: critical 1, high 2, medium 0, low 0, unknown 0"),
            "{t}"
        );
        assert!(t.contains("CVE after VEX: critical 0, high 2"), "{t}");
    }
}
