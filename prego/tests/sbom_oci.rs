//! Runs `prego sbom push <file> --oci <image>` (api.md section 17.7) against the mock registry in
//! `support/mock_registry.rs`, with the token exchange and the SBOM info route on the same server.

mod support {
    pub mod mock_registry;
}

use std::path::Path;
use std::process::{Command, Stdio};

use prego_auth::testing::TempDir;
use serde_json::{json, Value};
use support::mock_registry::{sha256, MockRegistry};

const BIN: &str = env!("CARGO_BIN_EXE_prego");
const KEY: &str = "prk_test_sbom_oci_secret";
// Payload {"sub":"prn_1","tid":"ten_1","exp":4102444800} (2100-01-01).
const REG_TOKEN: &str =
    "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwcm5fMSIsInRpZCI6InRlbl8xIiwiZXhwIjo0MTAyNDQ0ODAwfQ.c2ln";
const CDX: &str = include_str!("../../artifact-types/sbom/examples/syft-cyclonedx.json");
const REPO: &str = "acme/apps/web";
const IMAGE: &[u8] = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":"sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a","size":2},"layers":[]}"#;

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(reg: &MockRegistry, dir: &Path, args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .current_dir(dir)
        .args(args)
        .env_clear()
        .env("PREGO_TENANT", "acme")
        .env("PREGO_API_KEY", KEY)
        .env("PREGO_EDGE_CODE", "k7mq")
        .env(
            "PREGO_STS_URL",
            format!("http://{}/v1/sts/token", reg.host()),
        )
        .env("PREGO_OCI_HOSTS", reg.host())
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

/// A registry with the image `acme/apps/web:1.4.0`, the token exchange, and the SBOM info route of every
/// `oci-` version of `acme/apps/web`.
fn registry() -> (MockRegistry, String) {
    let reg = MockRegistry::start(&format!("acme:{KEY}"), 1024 * 1024);
    let image = sha256(IMAGE);
    reg.with(|s| {
        s.blobs.insert(
            (
                REPO.into(),
                "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a".into(),
            ),
            b"{}".to_vec(),
        );
        s.manifests.insert(
            (REPO.into(), image.clone()),
            (
                "application/vnd.oci.image.manifest.v1+json".into(),
                IMAGE.to_vec(),
            ),
        );
        s.tags.insert((REPO.into(), "1.4.0".into()), image.clone());
        let json_h = vec![("Content-Type".to_string(), "application/json".to_string())];
        s.extra.insert(
            "/v1/sts/token/e/k7mq".into(),
            (
                200,
                json_h.clone(),
                json!({"access_token": REG_TOKEN, "token_type": "Bearer", "expires_in": 900})
                    .to_string()
                    .into_bytes(),
            ),
        );
        s.extra_prefix.push((
            "/v1/sbom/acme/apps/web/oci-".into(),
            (
                200,
                json_h,
                json!({"id": "sbm_1", "namespace": "apps", "name": "web", "version": "oci-x",
                       "subject": {"kind": "digest", "digest": image, "ref": image},
                       "format": "cyclonedx", "spec_version": "1.6", "component_count": 2,
                       "components_indexed": true, "source": "oci_referrer"})
                .to_string()
                .into_bytes(),
            ),
        ));
    });
    (reg, image)
}

#[test]
fn push_an_sbom_as_a_referrer_of_an_image() {
    let (reg, image) = registry();
    let dir = TempDir::new("prego-sbom-oci-push");
    std::fs::write(dir.join("web.cdx.json"), CDX).unwrap();
    let target = format!("{}/{REPO}:1.4.0", reg.host());
    let first = run(
        &reg,
        &dir,
        &["sbom", "push", "web.cdx.json", "--oci", &target],
    );
    assert_eq!(first.code, 0, "{}", first.stderr);

    // The referrer: pushed by digest, with the SBOM as its one layer and the image as its subject.
    let referrer = reg.with(|s| {
        s.manifests
            .iter()
            .find(|((repo, d), _)| repo == REPO && *d != image)
            .map(|((_, d), (mt, body))| (d.clone(), mt.clone(), body.clone()))
            .expect("a referrer manifest")
    });
    let (digest, media_type, body) = referrer;
    assert_eq!(media_type, "application/vnd.oci.image.manifest.v1+json");
    let m: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(m["artifactType"], "application/vnd.cyclonedx+json");
    assert_eq!(
        m["config"]["mediaType"],
        "application/vnd.oci.empty.v1+json"
    );
    assert_eq!(m["subject"]["digest"], image);
    assert_eq!(m["subject"]["size"], IMAGE.len());
    assert_eq!(
        m["subject"]["mediaType"],
        "application/vnd.oci.image.manifest.v1+json"
    );
    let layers = m["layers"].as_array().unwrap();
    assert_eq!(layers.len(), 1);
    assert_eq!(layers[0]["mediaType"], "application/vnd.cyclonedx+json");
    assert_eq!(layers[0]["digest"], sha256(CDX.as_bytes()));
    assert_eq!(
        reg.blob(REPO, &sha256(CDX.as_bytes())).unwrap(),
        CDX.as_bytes()
    );
    // No tag moved.
    assert_eq!(reg.tag(REPO, "1.4.0").unwrap().0, image);

    let label = format!("oci-{}", &digest["sha256:".len().."sha256:".len() + 16]);
    assert!(
        first.stdout.contains(&format!(
            "{}/{REPO}@{digest} (referrer of {image})",
            reg.host()
        )),
        "{}",
        first.stdout
    );
    assert!(
        first.stdout.contains(&format!(
            "acme/apps/web@{label}: indexed (CycloneDX 1.6, 2 components, subject {image})"
        )),
        "{}",
        first.stdout
    );
    assert!(reg
        .requests()
        .iter()
        .any(|q| q.method == "GET" && q.target == format!("/v1/sbom/acme/apps/web/{label}/info")));

    // The same push again gives the same referrer: the blobs exist, and no other manifest is made.
    let again = run(
        &reg,
        &dir,
        &["sbom", "push", "web.cdx.json", "--oci", &target],
    );
    assert_eq!(again.code, 0, "{}", again.stderr);
    assert!(again.stderr.contains("exists"), "{}", again.stderr);
    assert!(again.stdout.contains(&digest), "{}", again.stdout);
    assert_eq!(reg.with(|s| s.manifests.len()), 2);
}

#[test]
fn a_digest_that_does_not_match_sends_nothing() {
    let (reg, _) = registry();
    let dir = TempDir::new("prego-sbom-oci-digest");
    std::fs::write(dir.join("web.cdx.json"), CDX).unwrap();
    let other = format!("{}/{REPO}@sha256:{}", reg.host(), "0".repeat(64));
    let out = run(
        &reg,
        &dir,
        &["sbom", "push", "web.cdx.json", "--oci", &other],
    );
    assert_ne!(out.code, 0);
    assert_eq!(reg.with(|s| s.manifests.len()), 1);
    assert!(!reg
        .requests()
        .iter()
        .any(|q| q.method == "PUT" || q.method == "POST"));
}

#[test]
fn local_checks_send_nothing() {
    let (reg, _) = registry();
    let dir = TempDir::new("prego-sbom-oci-local");
    std::fs::write(dir.join("bom.xml"), "<bom/>").unwrap();
    std::fs::write(dir.join("web.cdx.json"), CDX).unwrap();
    let host = reg.host();
    let cases: [(&[&str], &str); 4] = [
        (
            &[
                "sbom",
                "push",
                "bom.xml",
                "--oci",
                &format!("{host}/{REPO}:1.4.0"),
            ],
            "an XML document",
        ),
        (
            &[
                "sbom",
                "push",
                "web.cdx.json",
                "--oci",
                &format!("{host}/{REPO}"),
            ],
            "give the image with a tag or a digest",
        ),
        (&["sbom", "push", "web.cdx.json"], "--oci <image>:<tag>"),
        (
            &[
                "sbom",
                "push",
                "web.cdx.json",
                "acme/web@1.0.0",
                "--oci",
                &format!("{host}/{REPO}:1.4.0"),
            ],
            "--oci",
        ),
    ];
    for (args, want) in cases {
        let out = run(&reg, &dir, args);
        assert_ne!(out.code, 0, "{args:?}");
        assert!(out.stderr.contains(want), "{args:?}: {}", out.stderr);
    }
    assert!(reg.requests().is_empty());
}
