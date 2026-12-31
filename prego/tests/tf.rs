//! Runs `prego tf publish` and `prego tf token` (ADR-0076) against a mock control host.

use std::process::{Command, Stdio};

use prego_auth::testing::{MockResponse, MockServer, TempDir};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_prego");
const REG_TOKEN: &str =
    "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJwcm5fMSIsInRpZCI6InRlbl8xIiwiZXhwIjo0MTAyNDQ0ODAwfQ.c2ln";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(server: &MockServer, args: &[&str]) -> Run {
    let out = Command::new(BIN)
        .args(args)
        .env_clear()
        .env("PREGO_API_KEY", "prk_test_tf_secret")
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

fn module(name: &str) -> TempDir {
    let d = TempDir::new(name);
    std::fs::write(d.join("main.tf"), "variable \"name\" {}\n").unwrap();
    std::fs::write(d.join("README.md"), "# bastion\n").unwrap();
    std::fs::write(d.join("terraform.tfstate"), "{\"secret\":1}").unwrap();
    std::fs::create_dir_all(d.join(".terraform")).unwrap();
    std::fs::write(d.join(".terraform/x"), "cache").unwrap();
    d
}

fn tar_names(gz: &[u8]) -> Vec<String> {
    let mut a = tar::Archive::new(flate2::read::GzDecoder::new(gz));
    a.entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn publish_packs_uploads_and_prints_the_source() {
    let d = module("prego-tf-publish");
    let ds = d.str();
    let ds = ds.as_str();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            201,
            &json!({
                "upload_id": "tup_1",
                "expires_at": "2026-12-30T12:00:00Z",
                "part_size_max": 99614720,
                "part_size_min": 5242880,
                "version": "1.2.0",
                "size": 1
            })
            .to_string(),
        ),
        MockResponse::json(200, &json!({"complete": true}).to_string()),
        MockResponse::json(
            201,
            &json!({
                "id": "tfv_1",
                "version": "1.2.0",
                "sha256": "00",
                "size_bytes": 1,
                "published_by": "prn_1",
                "published_at": "2026-12-30T11:00:00Z",
                "attestation_id": "att_9",
                "source": "tf.prego.k8skill.com/acme_infra/bastion/aws"
            })
            .to_string(),
        ),
    ]);
    let r = run(
        &server,
        &[
            "tf",
            "publish",
            ds,
            "--version",
            "1.2.0",
            "--namespace",
            "infra",
            "--name",
            "bastion",
            "--system",
            "aws",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "tf.prego.k8skill.com/acme_infra/bastion/aws\n");
    assert!(r.stderr.contains("left out: .terraform/"), "{}", r.stderr);
    assert!(
        r.stderr.contains("left out: terraform.tfstate"),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains("published, attestation att_9"),
        "{}",
        r.stderr
    );

    let reqs = server.requests();
    assert_eq!(reqs.len(), 4);
    assert_eq!(reqs[1].method, "POST");
    assert_eq!(
        reqs[1].target,
        "/v1/tfmodule/acme/infra/bastion/aws/uploads"
    );
    let open: Value = serde_json::from_str(&reqs[1].body).unwrap();
    let archive = &reqs[2].raw;
    assert_eq!(open["version"], "1.2.0");
    assert_eq!(open["size"], archive.len());
    assert_eq!(open.as_object().unwrap().len(), 3, "{open}");
    let sha: String = Sha256::digest(archive)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(open["sha256"], sha);
    assert_eq!(reqs[2].method, "PUT");
    assert_eq!(
        reqs[2].target,
        "/v1/tfmodule/acme/infra/bastion/aws/uploads/tup_1/parts/1"
    );
    assert_eq!(tar_names(archive), ["README.md", "main.tf"]);
    assert_eq!(
        reqs[3].target,
        "/v1/tfmodule/acme/infra/bastion/aws/uploads/tup_1/commit"
    );
    assert_eq!(reqs[3].method, "POST");
    assert!(reqs[3].raw.is_empty(), "the commit body is empty");
    assert_eq!(
        reqs[3].header("authorization").as_deref(),
        Some(format!("Bearer {REG_TOKEN}").as_str())
    );
}

#[test]
fn a_version_that_exists_is_refused_and_the_session_not_opened() {
    let d = module("prego-tf-409");
    let ds = d.str();
    let ds = ds.as_str();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            409,
            &json!({"error": {"code": "conflict", "message": "version exists"}}).to_string(),
        ),
    ]);
    let r = run(
        &server,
        &[
            "tf",
            "publish",
            ds,
            "--version",
            "1.0.0",
            "--name",
            "bastion",
            "--system",
            "aws",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("version 1.0.0 exists"), "{}", r.stderr);
    assert_eq!(
        server.requests()[1].target,
        "/v1/tfmodule/acme/default/bastion/aws/uploads"
    );
}

#[test]
fn a_conflict_at_commit_cancels_the_upload() {
    let d = module("prego-tf-409-commit");
    let ds = d.str();
    let ds = ds.as_str();
    let server = MockServer::start(vec![
        sts_ok(),
        MockResponse::json(
            201,
            &json!({"upload_id": "tup_2", "part_size_max": 99614720}).to_string(),
        ),
        MockResponse::json(200, &json!({"complete": true}).to_string()),
        MockResponse::json(
            409,
            &json!({"error": {"code": "conflict", "message": "version exists"}}).to_string(),
        ),
        MockResponse::bytes(204, "text/plain", Vec::new()),
    ]);
    let r = run(
        &server,
        &[
            "tf",
            "publish",
            ds,
            "--version",
            "1.0.0",
            "--name",
            "bastion",
            "--system",
            "aws",
        ],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("version 1.0.0 exists"), "{}", r.stderr);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[4].method, "DELETE");
    assert_eq!(
        reqs[4].target,
        "/v1/tfmodule/acme/default/bastion/aws/uploads/tup_2"
    );
}

#[test]
fn dry_run_and_usage_errors_send_nothing() {
    let d = module("prego-tf-dry");
    let ds = d.str();
    let ds = ds.as_str();
    let server = MockServer::start(vec![]);
    let out = d.join("m.tar.gz");
    let out = out.to_string_lossy().into_owned();
    let r = run(
        &server,
        &[
            "tf",
            "publish",
            ds,
            "--version",
            "0.1.0",
            "--name",
            "bastion",
            "--system",
            "aws",
            "--dry-run",
            "--out",
            &out,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "tf.prego.k8skill.com/acme_default/bastion/aws\n");
    let bytes = std::fs::read(&out).unwrap();
    assert_eq!(tar_names(&bytes), ["README.md", "main.tf"]);

    for (args, want) in [
        (vec!["tf", "publish", ds], "--version"),
        (
            vec![
                "tf",
                "publish",
                ds,
                "--version",
                "v1.0.0",
                "--name",
                "b",
                "--system",
                "aws",
            ],
            "bad version",
        ),
        (
            vec!["tf", "publish", ds, "--version", "1.0.0", "--name", "b"],
            "together",
        ),
        (
            vec!["tf", "publish", ds, "--version", "1.0.0"],
            "give --name and --system",
        ),
        (
            vec![
                "tf",
                "publish",
                ds,
                "--version",
                "1.0.0",
                "--name",
                "b",
                "--system",
                "aws",
                "--namespace",
                "in_fra",
            ],
            "bad namespace",
        ),
        (
            vec![
                "tf",
                "publish",
                ds,
                "--version",
                "1.0.0",
                "--name",
                "b",
                "--system",
                "my-cloud",
            ],
            "bad module system",
        ),
        (
            vec![
                "tf",
                "publish",
                ds,
                "--version",
                "1.0.0",
                "--name",
                "b-",
                "--system",
                "aws",
            ],
            "bad module name",
        ),
        (vec!["tf", "pull"], "usage: prego tf"),
    ] {
        let r = run(&server, &args);
        assert_ne!(r.code, 0, "{args:?}");
        assert!(r.stderr.contains(want), "{args:?}: {}", r.stderr);
    }
    assert!(server.requests().is_empty());
}

#[test]
fn token_is_host_wide() {
    let server = MockServer::start(vec![sts_ok()]);
    let r = run(&server, &["tf", "token"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, format!("{REG_TOKEN}\n"));
    assert!(
        r.stderr.contains("TF_TOKEN_tf_prego_k8skill_com"),
        "{}",
        r.stderr
    );
    let form = server.requests()[0].form();
    assert_eq!(form["resource"], "https://tf.prego.k8skill.com/");

    let server = MockServer::start(vec![sts_ok()]);
    let r = run(
        &server,
        &["tf", "token", "--host", "tf-staging.prego.k8skill.com"],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TF_TOKEN_tf__staging_prego_k8skill_com"),
        "{}",
        r.stderr
    );
    assert_eq!(
        server.requests()[0].form()["resource"],
        "https://tf-staging.prego.k8skill.com/"
    );
}

#[test]
fn version_flag_still_works_outside_tf() {
    let server = MockServer::start(vec![]);
    let r = run(&server, &["--version"]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.starts_with("prego "), "{}", r.stdout);
}
