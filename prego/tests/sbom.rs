//! Runs `prego sbom` and `prego vuln` (ADR-0071) against a mock control host that serves the token exchange and
//! the routes `/v1/sbom/...` and `/v1/vuln/...` in the shapes of api.md section 17. The uploads are the example
//! files in `artifact-types/sbom/examples/` and `artifact-types/vuln-report/examples/`.

use std::process::{Command, Stdio};

use prego_auth::testing::{MockResponse, MockServer, TempDir};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_prego");
// Payload {"sub":"prn_1","tid":"ten_1","exp":4102444800} (2100-01-01).
const REG_TOKEN: &str =
    "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwcm5fMSIsInRpZCI6InRlbl8xIiwiZXhwIjo0MTAyNDQ0ODAwfQ.c2ln";
const CDX: &str = include_str!("../../artifact-types/sbom/examples/syft-cyclonedx.json");
const SPDX: &str = include_str!("../../artifact-types/sbom/examples/syft-spdx.json");
const GRYPE: &str = include_str!("../../artifact-types/vuln-report/examples/grype.json");
const TRIVY: &str = include_str!("../../artifact-types/vuln-report/examples/trivy.json");
const OSV: &str = include_str!("../../artifact-types/vuln-report/examples/osv-scanner.json");
const OPENVEX: &str = include_str!("../../artifact-types/vuln-report/examples/openvex.json");

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(server: &MockServer, dir: &std::path::Path, args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .current_dir(dir)
        .args(args)
        .env_clear()
        .env("PREGO_API_KEY", "prk_test_sbom_secret")
        .env("PREGO_TENANT", "acme")
        .env("PREGO_EDGE_CODE", "k7mq")
        .env(
            "PREGO_STS_URL",
            format!("{}/v1/sts/token", server.base_url()),
        )
        .env("HOME", "/nonexistent")
        .stdin(Stdio::null())
        .output()
        .expect("run prego");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn sts_ok() -> MockResponse {
    MockResponse::json(
        200,
        &json!({ "access_token": REG_TOKEN, "token_type": "Bearer", "expires_in": 900 })
            .to_string(),
    )
}

fn hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

fn sbom_item(version: &str, sha: &str, format: &str, spec: &str) -> Value {
    json!({"id": "sbm_1", "namespace": "default", "name": "core", "version": version,
           "subject": {"kind": "package", "type": "cargo", "namespace": "default", "name": "core",
                       "version": version, "ref": format!("cargo:default/core@{version}")},
           "format": format, "spec_version": spec, "sha256": sha, "size_bytes": 1000,
           "component_count": 2, "components_indexed": true, "source": "upload",
           "pushed_by": {"principal_id": "prn_1"}, "pushed_at": "2026-12-16T10:00:00Z",
           "attestation_id": "att_1"})
}

fn scan_item(sha: &str, format: &str) -> Value {
    json!({"id": "vsc_01", "report_id": "vrp_01",
           "sbom": {"id": "sbm_1", "namespace": "default", "name": "core", "version": "1.4.0",
                    "subject": {"ref": "cargo:default/core@1.4.0"}},
           "input_format": format, "scanner": {"name": "grype", "version": "0.86.1"},
           "advisory_db": {"name": "grype-db", "built_at": "2026-12-15T04:00:00Z"},
           "scanned_at": "2026-12-16T09:58:00Z", "scanned_at_source": "document", "age_days": 0, "stale": false,
           "counts": {"critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0},
           "counts_after_vex": {"critical": 0, "high": 0, "medium": 1, "low": 0, "unknown": 0},
           "finding_count": 1, "sha256": sha, "size_bytes": 900, "pushed_by": {"principal_id": "prn_1"},
           "pushed_at": "2026-12-16T10:01:00Z", "attestation_id": "att_2", "informational": true})
}

#[test]
fn push_a_cyclonedx_sbom_with_a_package_subject() {
    let dir = TempDir::new("prego-sbom-push");
    std::fs::write(dir.join("core.cdx.json"), CDX).unwrap();
    let sha = hex(CDX.as_bytes());
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            201,
            &json!({"created": true, "sbom": sbom_item("1.4.0", &sha, "cyclonedx", "1.6")})
                .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "core.cdx.json",
            "acme/core@1.4.0",
            "--subject",
            "cargo:default/core@1.4.0",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(&format!(
            "acme/default/core@1.4.0: published (sha256:{sha}, CycloneDX 1.6, 2 components, subject \
             cargo:default/core@1.4.0)"
        )),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(reqs[1].method, "PUT");
    assert_eq!(
        reqs[1].target,
        "/v1/sbom/acme/default/core/1.4.0?subject=cargo%3Adefault%2Fcore%401.4.0"
    );
    assert_eq!(
        reqs[1].header("content-type").as_deref(),
        Some("application/json")
    );
    assert_eq!(reqs[1].body, CDX);
}

#[test]
fn push_an_spdx_sbom_again_is_no_change() {
    let dir = TempDir::new("prego-sbom-same");
    std::fs::write(dir.join("core.spdx.json"), SPDX).unwrap();
    let sha = hex(SPDX.as_bytes());
    let digest = format!("sha256:{}", "b".repeat(64));
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"created": false, "sbom": sbom_item("1.4.0", &format!("sha256:{sha}"), "spdx", "2.3")})
                .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "core.spdx.json",
            "acme/team/core@1.4.0",
            "--subject",
            &digest,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(&format!(
            "acme/team/core@1.4.0: no change, the version has these bytes (sha256:{sha})"
        )),
        "{}",
        r.stdout
    );
    assert!(server.requests()[1]
        .target
        .starts_with("/v1/sbom/acme/team/core/1.4.0?subject=sha256%3Abbbb"));
}

#[test]
fn refused_formats_send_nothing() {
    let dir = TempDir::new("prego-sbom-refuse");
    std::fs::write(dir.join("bom.xml"), "<?xml version=\"1.0\"?>\n<bom/>\n").unwrap();
    std::fs::write(
        dir.join("old.spdx.json"),
        json!({"spdxVersion": "SPDX-2.2", "packages": []}).to_string(),
    )
    .unwrap();
    let server = MockServer::start(vec![]);
    for (file, word) in [
        ("bom.xml", "an XML document"),
        ("old.spdx.json", "`SPDX-2.2`"),
    ] {
        let r = run(
            &server,
            &dir,
            &[
                "sbom",
                "push",
                file,
                "acme/core@1.4.0",
                "--subject",
                "cargo:default/core@1.4.0",
            ],
        );
        assert_eq!(r.code, 1, "{}", r.stderr);
        assert!(r.stderr.contains(word), "{}", r.stderr);
        assert!(
            r.stderr
                .contains("CycloneDX JSON 1.4, 1.5, 1.6 or 1.7, or SPDX JSON 2.3"),
            "{}",
            r.stderr
        );
        assert!(r.stderr.contains("Nothing was sent"), "{}", r.stderr);
    }
    // No subject, a bad subject, no version: refused by prego.
    let r = run(
        &server,
        &dir,
        &["sbom", "push", "bom.xml", "acme/core@1.4.0"],
    );
    assert!(r.stderr.contains("give --subject"), "{}", r.stderr);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "bom.xml",
            "acme/core@1.4.0",
            "--subject",
            "core@1.4.0",
        ],
    );
    assert!(r.stderr.contains("bad subject"), "{}", r.stderr);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "bom.xml",
            "acme/core",
            "--subject",
            "cargo:default/core@1.4.0",
        ],
    );
    assert!(r.stderr.contains("give the version"), "{}", r.stderr);
    assert!(server.requests().is_empty());
}

#[test]
fn a_version_label_used_before_is_a_conflict() {
    let dir = TempDir::new("prego-sbom-conflict");
    std::fs::write(dir.join("core.cdx.json"), CDX).unwrap();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            409,
            &json!({"error": {"code": "conflict", "message": "version 1.4.0 has other bytes"}})
                .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "core.cdx.json",
            "acme/core@1.4.0",
            "--subject",
            "cargo:default/core@1.4.0",
        ],
    );
    assert_eq!(r.code, 1);
    assert!(
        r.stderr
            .contains("acme/default/core@1.4.0: 409 conflict: version 1.4.0 has other bytes"),
        "{}",
        r.stderr
    );
}

#[test]
fn list_versions_follows_the_before_cursor() {
    let dir = TempDir::new("prego-sbom-versions");
    let a = sbom_item("1.5.0", "aa", "cyclonedx", "1.6");
    let b = sbom_item("1.4.0", "bb", "spdx", "2.3");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(200, &json!({"items": [a], "next": "c1"}).to_string()),
        MockResponse::json(200, &json!({"items": [b], "next": null}).to_string()),
    ]);
    let r = run(&server, &dir, &["sbom", "list", "acme/default/core"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{}", r.stdout);
    assert!(lines[0].starts_with(
        "acme/default/core@1.5.0  CycloneDX 1.6  2 components  subject cargo:default/core@1.5.0"
    ));
    assert!(lines[1].starts_with("acme/default/core@1.4.0  SPDX 2.3"));
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/sbom/acme/default/core/versions?limit=100"
    );
    assert_eq!(
        reqs[2].target,
        "/v1/sbom/acme/default/core/versions?limit=100&before=c1"
    );
}

#[test]
fn list_names_and_by_subject() {
    let dir = TempDir::new("prego-sbom-names");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [{"name": "core", "version_count": 3, "updated_at": "2026-12-16T10:00:00Z"}],
                    "next": null})
            .to_string(),
        ),
    ]);
    let r = run(&server, &dir, &["sbom", "list", "acme"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "acme/default/core  3 versions  updated 2026-12-16T10:00:00Z"
    );
    assert_eq!(
        server.requests()[1].target,
        "/v1/sbom/acme/default?limit=100"
    );

    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [sbom_item("1.4.0", "aa", "cyclonedx", "1.6")]}).to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "list",
            "acme",
            "--subject",
            "cargo:default/core@1.4.0",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .starts_with("acme/default/core@1.4.0  CycloneDX 1.6"),
        "{}",
        r.stdout
    );
    assert_eq!(
        server.requests()[1].target,
        "/v1/sbom/acme/by-subject?subject=cargo%3Adefault%2Fcore%401.4.0"
    );
}

#[test]
fn get_the_newest_version_and_its_components() {
    let dir = TempDir::new("prego-sbom-get");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [sbom_item("1.5.0", "aa", "cyclonedx", "1.6")], "next": "x"})
                .to_string(),
        ),
        MockResponse::json(
            200,
            &sbom_item("1.5.0", "aa", "cyclonedx", "1.6").to_string(),
        ),
    ]);
    let r = run(&server, &dir, &["sbom", "get", "acme/core"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("acme/default/core@1.5.0\n"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("  subject      cargo:default/core@1.5.0"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("  pushed       2026-12-16T10:00:00Z by prn_1"),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/sbom/acme/default/core/versions?limit=1"
    );
    assert_eq!(reqs[2].target, "/v1/sbom/acme/default/core/1.5.0/info");

    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [{"name": "time", "version": "0.3.20", "purl": "pkg:cargo/time@0.3.20",
                               "hashes": [], "licenses": ["MIT OR Apache-2.0"]}],
                    "next": null, "components_indexed": true})
            .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &["sbom", "get", "acme/core@1.4.0", "--purl", "pkg:cargo/time"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.trim(), "time@0.3.20  pkg:cargo/time@0.3.20");
    assert_eq!(
        server.requests()[1].target,
        "/v1/sbom/acme/default/core/1.4.0/components?purl=pkg%3Acargo%2Ftime&limit=1000"
    );
}

#[test]
fn pull_checks_the_sha256() {
    let dir = TempDir::new("prego-sbom-pull");
    let sha = hex(CDX.as_bytes());
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::bytes(200, "application/json", CDX.as_bytes().to_vec())
            .with_header("X-Prego-Sha256", &sha),
    ]);
    let r = run(
        &server,
        &dir,
        &["sbom", "pull", "acme/core@1.4.0", "--out", "core.cdx.json"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        std::fs::read_to_string(dir.join("core.cdx.json")).unwrap(),
        CDX
    );
    assert!(
        r.stderr
            .contains(&format!("acme/default/core@1.4.0 sha256:{sha}")),
        "{}",
        r.stderr
    );
    assert_eq!(
        server.requests()[1].target,
        "/v1/sbom/acme/default/core/1.4.0"
    );

    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::bytes(200, "application/json", CDX.as_bytes().to_vec())
            .with_header("X-Prego-Sha256", &"0".repeat(64)),
    ]);
    let r = run(
        &server,
        &dir,
        &["sbom", "pull", "acme/core@1.4.0", "--out", "bad.json"],
    );
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("Nothing was written"), "{}", r.stderr);
    assert!(!dir.join("bad.json").exists());
}

#[test]
fn search_a_component_by_purl() {
    let dir = TempDir::new("prego-sbom-search");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [{"component": {"name": "time", "version": "0.3.20", "purl": "pkg:cargo/time@0.3.20",
                                             "hashes": [], "licenses": []},
                               "sbom": {"namespace": "default", "name": "core", "version": "1.4.0", "id": "sbm_1",
                                        "subject": {"ref": "cargo:default/core@1.4.0"}}}],
                    "next": null})
            .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &["sbom", "search", "acme", "--purl", "pkg:cargo/time"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "time@0.3.20  pkg:cargo/time@0.3.20  in acme/default/core@1.4.0 (subject cargo:default/core@1.4.0)"
    );
    assert_eq!(
        server.requests()[1].target,
        "/v1/sbom/acme/components?purl=pkg%3Acargo%2Ftime&limit=100"
    );
    let r = run(&server, &dir, &["sbom", "search", "acme"]);
    assert!(
        r.stderr.contains("give --purl <purl> or --name <name>"),
        "{}",
        r.stderr
    );
}

#[test]
fn badges_for_two_subjects() {
    let dir = TempDir::new("prego-sbom-badge");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"subject": {"ref": "cargo:default/core@1.4.0"},
                    "sbom": {"id": "sbm_1", "namespace": "default", "name": "core", "version": "1.4.0",
                             "pushed_at": "2026-12-16T10:00:00Z"},
                    "cve": {"report_id": "vrp_01", "scan_id": "vsc_01", "scanned_at": "2026-12-13T10:00:00Z",
                            "age_days": 3, "stale": false, "informational": true,
                            "counts_after_vex": {"critical": 0, "high": 2, "medium": 5, "low": 1, "unknown": 0}}})
            .to_string(),
        ),
        MockResponse::json(
            200,
            &json!({"subject": {"ref": "oci:default/web@1.4.0"}, "sbom": null, "cve": null}).to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "badge",
            "acme",
            "cargo:default/core@1.4.0",
            "oci:default/web@1.4.0",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines: Vec<&str> = r.stdout.lines().collect();
    assert_eq!(
        lines[0],
        "cargo:default/core@1.4.0  SBOM acme/default/core@1.4.0  CVE critical 0, high 2, medium 5, low 1, \
         unknown 0 (scanned 3 days ago)"
    );
    assert_eq!(lines[1], "oci:default/web@1.4.0  no SBOM  no CVE scan");
    assert!(lines[2].contains("informational"), "{}", r.stdout);
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/sbom/acme/badge?subject=cargo%3Adefault%2Fcore%401.4.0"
    );
    assert_eq!(
        reqs[2].target,
        "/v1/sbom/acme/badge?subject=oci%3Adefault%2Fweb%401.4.0"
    );
    let r = run(&server, &dir, &["sbom", "badge", "acme", "web@1.4.0"]);
    assert!(r.stderr.contains("bad subject"), "{}", r.stderr);
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn a_hidden_sbom_is_not_found() {
    let dir = TempDir::new("prego-sbom-404");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(404, &json!({"error": {"code": "not_found"}}).to_string()),
    ]);
    let r = run(&server, &dir, &["sbom", "get", "acme/core@1.4.0"]);
    assert_eq!(r.code, 1);
    assert!(
        r.stderr
            .contains("acme/default/core@1.4.0: not found, or you have no grant for it"),
        "{}",
        r.stderr
    );
}

#[test]
fn push_a_grype_scan() {
    let dir = TempDir::new("prego-vuln-push");
    std::fs::write(dir.join("grype.json"), GRYPE).unwrap();
    let sha = hex(GRYPE.as_bytes());
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(201, &scan_item(&sha, "grype").to_string()),
    ]);
    let r = run(
        &server,
        &dir,
        &["vuln", "push", "grype.json", "acme/core@1.4.0"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(
            "acme/default/core@1.4.0: scan vsc_01 (grype 0.86.1, grype-db built 2026-12-15T04:00:00Z)"
        ),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("  CVE: critical 0, high 0, medium 1, low 0, unknown 0"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout
            .contains("It does not certify that the artifact is safe"),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].target, "/v1/vuln/acme/default/core/1.4.0/scans");
    assert_eq!(reqs[1].body, GRYPE);
}

#[test]
fn push_trivy_and_osv_scanner_with_and_without_a_format() {
    let dir = TempDir::new("prego-vuln-formats");
    std::fs::write(dir.join("trivy.json"), TRIVY).unwrap();
    std::fs::write(dir.join("osv.json"), OSV).unwrap();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(201, &scan_item(&hex(TRIVY.as_bytes()), "trivy").to_string()),
        sts_ok(),
        MockResponse::json(
            200,
            &scan_item(&hex(OSV.as_bytes()), "osv-scanner").to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "vuln",
            "push",
            "trivy.json",
            "acme/core@1.4.0",
            "--format",
            "trivy",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = run(
        &server,
        &dir,
        &["vuln", "push", "osv.json", "acme/core@1.4.0"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("acme/default/core@1.4.0: no change, this file is scan vsc_01 already"),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/vuln/acme/default/core/1.4.0/scans?format=trivy"
    );
    assert_eq!(reqs[3].target, "/v1/vuln/acme/default/core/1.4.0/scans");
}

#[test]
fn an_unknown_scan_file_sends_nothing() {
    let dir = TempDir::new("prego-vuln-unknown");
    std::fs::write(dir.join("x.json"), json!({"runs": []}).to_string()).unwrap();
    let server = MockServer::start(vec![]);
    let r = run(
        &server,
        &dir,
        &["vuln", "push", "x.json", "acme/core@1.4.0"],
    );
    assert_eq!(r.code, 1);
    assert!(
        r.stderr.contains("prego cannot tell the format"),
        "{}",
        r.stderr
    );
    let r = run(
        &server,
        &dir,
        &[
            "vuln",
            "push",
            "x.json",
            "acme/core@1.4.0",
            "--format",
            "sarif",
        ],
    );
    assert!(r.stderr.contains("--format `sarif`"), "{}", r.stderr);
    let r = run(&server, &dir, &["vuln", "push", "x.json", "acme/core"]);
    assert!(r.stderr.contains("give the SBOM version"), "{}", r.stderr);
    assert!(server.requests().is_empty());
}

#[test]
fn get_the_latest_scan_with_findings() {
    let dir = TempDir::new("prego-vuln-get");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(200, &scan_item("aa", "grype").to_string()),
        MockResponse::json(
            200,
            &json!({"items": [{"advisory_id": "CVE-2026-00001", "aliases": ["GHSA-0000-0000-0001"],
                               "severity": "medium", "cvss": 5.3,
                               "component": {"name": "time", "version": "0.3.20", "purl": "pkg:cargo/time@0.3.20"},
                               "fixed_version": "0.3.37",
                               "vex": {"status": "not_affected", "justification": "x", "vex_id": "vex_1"}}],
                    "next": null})
            .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "vuln",
            "get",
            "acme/core@1.4.0",
            "--severity",
            "medium,high",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("  medium   CVE-2026-00001  time@0.3.20  fixed in 0.3.37  VEX not_affected"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("informational"), "{}", r.stdout);
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/vuln/acme/default/core/1.4.0/scans/latest"
    );
    assert_eq!(
        reqs[2].target,
        "/v1/vuln/acme/default/core/1.4.0/scans/vsc_01/findings?severity=medium%2Chigh&limit=100"
    );
}

#[test]
fn list_reports_and_scans() {
    let dir = TempDir::new("prego-vuln-list");
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            200,
            &json!({"items": [{"name": "core", "sbom_version": "1.4.0", "report_id": "vrp_01",
                               "latest": scan_item("aa", "grype")},
                              {"name": "web", "sbom_version": "2.0.0", "report_id": "vrp_02", "latest": null}],
                    "next": null})
            .to_string(),
        ),
        sts_ok(),
        MockResponse::json(200, &json!({"items": [scan_item("aa", "grype")], "next": null}).to_string()),
    ]);
    let r = run(&server, &dir, &["vuln", "list", "acme"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(
            "acme/default/core@1.4.0  CVE: critical 0, high 0, medium 1, low 0, unknown 0  scanned 2026-12-16T09:58:00Z"
        ),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("acme/default/web@2.0.0  no scan"),
        "{}",
        r.stdout
    );
    let r = run(&server, &dir, &["vuln", "list", "acme/core@1.4.0"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .starts_with("vsc_01  grype 0.86.1  scanned 2026-12-16T09:58:00Z  CVE:"),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(reqs[1].target, "/v1/vuln/acme/default?limit=100");
    assert_eq!(
        reqs[3].target,
        "/v1/vuln/acme/default/core/1.4.0/scans?limit=100"
    );
}

#[test]
fn get_the_original_scan_file() {
    let dir = TempDir::new("prego-vuln-original");
    let sha = hex(GRYPE.as_bytes());
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(200, &scan_item(&sha, "grype").to_string()),
        MockResponse::bytes(200, "application/json", GRYPE.as_bytes().to_vec())
            .with_header("X-Prego-Sha256", &sha),
    ]);
    let r = run(
        &server,
        &dir,
        &[
            "vuln",
            "get",
            "acme/core@1.4.0",
            "--scan",
            "vsc_01",
            "--original",
            "--out",
            "g.json",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(std::fs::read_to_string(dir.join("g.json")).unwrap(), GRYPE);
    let reqs = server.requests();
    assert_eq!(
        reqs[1].target,
        "/v1/vuln/acme/default/core/1.4.0/scans/vsc_01"
    );
    assert_eq!(
        reqs[2].target,
        "/v1/vuln/acme/default/core/1.4.0/scans/vsc_01/original"
    );
}

#[test]
fn attach_an_openvex_document() {
    let dir = TempDir::new("prego-vuln-vex");
    std::fs::write(dir.join("vex.json"), OPENVEX).unwrap();
    std::fs::write(dir.join("not-vex.json"), GRYPE).unwrap();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            201,
            &json!({"id": "vex_01", "format": "openvex", "statement_count": 1, "matched_findings": 1,
                    "pushed_by": {"principal_id": "prn_1"}, "pushed_at": "2026-12-16T11:00:00Z"})
            .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &dir,
        &["vuln", "vex", "vex.json", "acme/core@1.4.0"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains(
            "acme/default/core@1.4.0: VEX vex_01 (openvex, statements: 1, findings matched: 1)"
        ),
        "{}",
        r.stdout
    );
    let reqs = server.requests();
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(reqs[1].target, "/v1/vuln/acme/default/core/1.4.0/vex");
    assert_eq!(reqs[1].body, OPENVEX);
    let r = run(
        &server,
        &dir,
        &["vuln", "vex", "not-vex.json", "acme/core@1.4.0"],
    );
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("not an OpenVEX document"), "{}", r.stderr);
    assert_eq!(server.requests().len(), 2);
}

/// A `503 d1_busy` with `Retry-After` (registry 1.44.1). `0` keeps the test fast.
fn d1_busy(retry_after: &str) -> MockResponse {
    MockResponse::json(
        503,
        &json!({"error": {"code": "d1_busy", "message": "The database did not answer in time. Try again.",
                          "request_id": "req_1"}})
        .to_string(),
    )
    .with_header("Retry-After", retry_after)
}

#[test]
fn a_busy_database_is_tried_again_for_the_token_and_a_read() {
    let dir = TempDir::new("prego-sbom-busy");
    let server = MockServer::start(vec![
        d1_busy("0"),
        sts_ok(),
        d1_busy("0"),
        MockResponse::json(200, &json!({"items": [], "next": null}).to_string()),
    ]);
    let r = run(&server, &dir, &["sbom", "list", "acme"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[1].target, reqs[0].target);
    assert_eq!(reqs[3].target, "/v1/sbom/acme/default?limit=100");
    assert!(
        r.stderr
            .contains("the STS is busy (HTTP 503); trying again in 0 s (1 of 2)"),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr
            .contains("is busy (HTTP 503); trying again in 0 s (1 of 2)"),
        "{}",
        r.stderr
    );
}

#[test]
fn a_busy_database_shows_the_registry_message_after_the_last_try() {
    let dir = TempDir::new("prego-sbom-busy-end");
    let server = MockServer::start(vec![sts_ok(), d1_busy("0"), d1_busy("0"), d1_busy("0")]);
    let r = run(&server, &dir, &["sbom", "list", "acme"]);
    assert_ne!(r.code, 0);
    assert_eq!(server.requests().len(), 4);
    assert!(
        r.stderr
            .contains("503 d1_busy: The database did not answer in time. Try again."),
        "{}",
        r.stderr
    );
    assert!(!r.stderr.contains("network"), "{}", r.stderr);
}

#[test]
fn a_busy_database_is_not_tried_again_for_an_upload() {
    let dir = TempDir::new("prego-sbom-busy-push");
    std::fs::write(dir.join("core.cdx.json"), CDX).unwrap();
    let server = MockServer::start(vec![sts_ok(), d1_busy("0")]);
    let r = run(
        &server,
        &dir,
        &[
            "sbom",
            "push",
            "core.cdx.json",
            "acme/core@1.4.0",
            "--subject",
            "cargo:default/core@1.4.0",
        ],
    );
    assert_ne!(r.code, 0);
    assert_eq!(server.requests().len(), 2);
    assert!(
        r.stderr
            .contains("The database did not answer in time. Try again."),
        "{}",
        r.stderr
    );
}
