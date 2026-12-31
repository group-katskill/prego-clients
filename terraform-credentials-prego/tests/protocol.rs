//! Spawns the binary, speaks the credentials helper protocol of OpenTofu and Terraform, and checks the answers.

use std::io::Write;
use std::process::{Command, Stdio};

use prego_auth::testing::{MockResponse, MockServer, TempDir};
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_terraform-credentials-prego");
const API_KEY: &str = "prk_test_tf_secret";
const REG_TOKEN: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZiJ9.c2ln";
const HOST: &str = "tf.prego.k8skill.com";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn binary");
    let _ = child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"token":"from-login"}"#);
    let out = child.wait_with_output().unwrap();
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

fn env_for(server: &MockServer) -> Vec<(&'static str, String)> {
    vec![
        ("PREGO_TENANT", "acme".into()),
        ("PREGO_API_KEY", API_KEY.into()),
        ("PREGO_EDGE_CODE", "k7mq".into()),
        (
            "PREGO_STS_URL",
            format!("{}/v1/sts/token", server.base_url()),
        ),
    ]
}

fn pairs<'a>(v: &'a [(&'static str, String)]) -> Vec<(&'static str, &'a str)> {
    v.iter().map(|(k, s)| (*k, s.as_str())).collect()
}

#[test]
fn get_asks_the_sts_for_a_host_wide_token() {
    let server = MockServer::start(vec![sts_ok()]);
    let env = env_for(&server);
    let r = run(&["get", HOST], &pairs(&env));
    assert_eq!(r.code, 0, "{}", r.stderr);
    let v: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v, json!({ "token": REG_TOKEN }));
    assert!(r.stderr.is_empty(), "{}", r.stderr);
    assert!(!r.stdout.contains(API_KEY));
    let reqs = server.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].target, "/v1/sts/token/e/k7mq");
    let form = reqs[0].form();
    assert_eq!(form["resource"], "https://tf.prego.k8skill.com/");
    assert_eq!(form["tenant"], "acme");
    assert_eq!(form["subject_token"], API_KEY);
}

#[test]
fn the_token_is_cached_in_the_runtime_dir() {
    let dir = TempDir::new("tf-helper-runtime");
    let server = MockServer::start(vec![sts_ok()]);
    let mut env = env_for(&server);
    env.push(("XDG_RUNTIME_DIR", dir.str()));
    for _ in 0..2 {
        let r = run(&["--tenant", "acme", "get", HOST], &pairs(&env));
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert!(r.stdout.contains(REG_TOKEN));
    }
    // One STS request for the two runs.
    assert_eq!(server.requests().len(), 1);
    let files: Vec<_> = std::fs::read_dir(dir.join("prego"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0].starts_with("tf-") && files[0].ends_with(".json"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(dir.join("prego").join(&files[0])).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
}

#[test]
fn other_hosts_store_forget_and_errors() {
    let server = MockServer::start(vec![]);
    let env = env_for(&server);
    let r = run(&["get", "registry.terraform.io"], &pairs(&env));
    assert_eq!((r.code, r.stdout.as_str()), (0, "{}\n"));
    for a in ["store", "forget"] {
        let r = run(&[a, HOST], &pairs(&env));
        assert_eq!(r.code, 1);
        assert!(r.stdout.is_empty());
        assert!(r.stderr.contains("prego login"), "{}", r.stderr);
    }
    assert!(server.requests().is_empty());

    // No tenant: a clear error on stderr, nothing on stdout.
    let r = run(&["get", HOST], &[("PREGO_API_KEY", API_KEY)]);
    assert_eq!(r.code, 1);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.contains("tenant"), "{}", r.stderr);
}

#[test]
fn version_and_help() {
    let r = run(&["--version"], &[]);
    assert_eq!(r.code, 0);
    assert!(r.stdout.starts_with("terraform-credentials-prego "));
    let r = run(&["--help"], &[]);
    assert!(r.stdout.contains("credentials_helper \"prego\""));
}
