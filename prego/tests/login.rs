//! `prego login`, `status`, `logout` and the login session as the last identity source, against a mock STS.
//! The session goes to a test directory store (`PREGO_TEST_SESSION_DIR`, test builds only).

use std::process::Command;

use prego_auth::testing::{MockResponse, MockServer, TempDir};
use serde_json::json;

const BIN: &str = env!("CARGO_BIN_EXE_prego");
const REG_1: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkcm5fMSJ9.b25l";
const REG_2: &str = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJkcm5fMiJ9.dHdv";

struct Run {
    code: i32,
    stdout: String,
    stderr: String,
}

fn run(args: &[&str], env: &[(&str, &str)]) -> Run {
    let mut cmd = Command::new(BIN);
    cmd.args(args).env_clear();
    for (k, v) in env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run prego");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn temp_dir(name: &str) -> TempDir {
    TempDir::new(&format!("prego-login-{name}"))
}

fn start_answer() -> MockResponse {
    MockResponse::json(
        200,
        &json!({
            "device_code": "dc-1", "user_code": "WXYZ-2345",
            "verification_uri": "https://console.example.test/device",
            "verification_uri_complete": "https://console.example.test/device?code=WXYZ-2345",
            "expires_in": 300, "interval": 1
        })
        .to_string(),
    )
}

fn token_answer(access: &str, refresh: &str) -> MockResponse {
    MockResponse::json(
        200,
        &json!({
            "access_token": access, "token_type": "Bearer", "expires_in": 900,
            "refresh_token": refresh,
            "session": {
                "id": "dvs_01", "name": "prego-cli on laptop",
                "access": [{"ecosystem": "any", "namespace": "default", "actions": ["read", "publish"]}],
                "idle_expires_at": 4_102_444_800i64, "expires_at": 4_102_444_800i64
            }
        })
        .to_string(),
    )
}

struct Env {
    _server_url: String,
    sts: String,
    store: String,
    runtime: String,
    // Removed with the Env, after the test.
    _dirs: [TempDir; 2],
}

impl Env {
    fn new(server: &MockServer, name: &str) -> Self {
        let store = temp_dir(&format!("{name}-store"));
        let runtime = temp_dir(&format!("{name}-run"));
        Env {
            _server_url: server.base_url(),
            sts: format!("{}/v1/sts/token", server.base_url()),
            store: store.display().to_string(),
            runtime: runtime.display().to_string(),
            _dirs: [store, runtime],
        }
    }

    fn vars(&self) -> Vec<(&str, &str)> {
        vec![
            ("PREGO_TENANT", "acme"),
            ("PREGO_EDGE_CODE", "k7mq"),
            ("PREGO_STS_URL", self.sts.as_str()),
            ("PREGO_TEST_SESSION_DIR", self.store.as_str()),
            ("XDG_RUNTIME_DIR", self.runtime.as_str()),
        ]
    }
}

#[test]
fn login_status_token_logout() {
    let server = MockServer::start(vec![
        start_answer(),
        MockResponse::json(400, r#"{"error":"authorization_pending"}"#),
        token_answer(REG_1, "rt-1"),
        token_answer(REG_2, "rt-2"),
        MockResponse::json(200, "{}"),
    ]);
    let env = Env::new(&server, "flow");
    let vars = env.vars();

    let r = run(&["login", "--publish", "--no-browser"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("  https://console.example.test/device?code=WXYZ-2345\n"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("WXYZ-2345"), "{}", r.stderr);
    assert!(
        r.stderr.contains("Logged in to tenant acme."),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty());

    let r = run(&["status"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("Tenant:    acme"), "{}", r.stdout);
    assert!(
        r.stdout.contains("prego-cli on laptop (dvs_01)"),
        "{}",
        r.stdout
    );
    assert!(
        r.stdout.contains("read, publish (any, default)"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("rt-1") && !r.stdout.contains(REG_1));

    // The token from the login is still fresh: no request.
    let r = run(&["token"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, format!("{REG_1}\n"));

    // A token for a resource: one refresh with the stored refresh token.
    let res = "https://cargo.prego.k8skill.com/t/acme/default/";
    let r = run(&["token", "--resource", res], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, format!("{REG_2}\n"));

    // An API key comes first: the session is not used, and status says so.
    let mut with_key = vars.clone();
    with_key.push(("PREGO_API_KEY", "prk_x"));
    let r = run(&["status"], &with_key);
    assert!(r.stdout.contains("PREGO_API_KEY is set"), "{}", r.stdout);

    let r = run(&["logout"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("Logged out of tenant acme"),
        "{}",
        r.stderr
    );

    let r = run(&["status"], &vars);
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("not logged in"), "{}", r.stderr);

    let reqs = server.requests();
    assert_eq!(reqs.len(), 5);
    assert_eq!(reqs[0].target, "/v1/sts/device/e/k7mq/start");
    let start: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(start["access"][0]["actions"], json!(["read", "publish"]));
    assert!(start["client"].as_str().unwrap().starts_with("prego-cli/"));
    assert_eq!(reqs[3].target, "/v1/sts/token/e/k7mq");
    assert_eq!(reqs[3].form()["grant_type"], "refresh_token");
    assert_eq!(reqs[3].form()["refresh_token"], "rt-1");
    assert_eq!(reqs[3].form()["resource"], res);
    assert_eq!(reqs[4].target, "/v1/sts/device/e/k7mq/revoke");
    assert_eq!(reqs[4].form()["refresh_token"], "rt-2");
}

#[test]
fn no_source_and_no_session_lists_prego_login() {
    let server = MockServer::start(vec![]);
    let env = Env::new(&server, "none");
    let r = run(&["token"], &env.vars());
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("device (prego login)"), "{}", r.stderr);
    assert!(server.requests().is_empty());
}

#[test]
fn an_ended_session_says_login_again() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer(REG_1, "rt-1"),
        MockResponse::json(
            400,
            r#"{"error":"invalid_grant","error_description":"the login session ended; run prego login again"}"#,
        ),
    ]);
    let env = Env::new(&server, "ended");
    let vars = env.vars();
    assert_eq!(run(&["login", "--no-browser"], &vars).code, 0);
    let r = run(
        &[
            "token",
            "--resource",
            "https://cargo.prego.k8skill.com/t/acme/default/",
        ],
        &vars,
    );
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("run prego login again"), "{}", r.stderr);
    assert_eq!(run(&["status"], &vars).code, 1);
}

#[test]
fn exec_with_a_session_writes_no_netrc_file() {
    let server = MockServer::start(vec![start_answer(), token_answer(REG_1, "rt-1")]);
    let env = Env::new(&server, "exec");
    let mut vars = env.vars();
    assert_eq!(run(&["login", "--no-browser"], &vars).code, 0);
    vars.push(("PATH", "/usr/bin:/bin"));
    let r = run(
        &[
            "exec",
            "--",
            "sh",
            "-c",
            "test -z \"$NETRC\" && test -n \"$PREGO_NPM_TOKEN\"",
        ],
        &vars,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("no NETRC file"), "{}", r.stderr);
}

fn token_answer_for(access: &serde_json::Value, refresh: &str) -> MockResponse {
    MockResponse::json(
        200,
        &json!({
            "access_token": REG_1, "token_type": "Bearer", "expires_in": 900,
            "refresh_token": refresh,
            "session": {
                "id": "dvs_02", "name": "prego-cli on laptop", "access": access,
                "idle_expires_at": 4_102_444_800i64, "expires_at": 4_102_444_800i64
            }
        })
        .to_string(),
    )
}

#[test]
fn login_for_a_namespace_asks_for_it_and_status_shows_it() {
    let approved = json!([
        {"ecosystem": "any", "namespace": "releases", "actions": ["read", "publish"]},
        {"ecosystem": "any", "namespace": "team-a", "actions": ["read", "publish"]}
    ]);
    let server = MockServer::start(vec![start_answer(), token_answer_for(&approved, "rt-1")]);
    let env = Env::new(&server, "ns");
    let vars = env.vars();

    let r = run(
        &[
            "login",
            "--publish",
            "--no-browser",
            "--namespace",
            "releases",
            "--namespace=team-a",
        ],
        &vars,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("read, publish (any, releases); read, publish (any, team-a)"),
        "{}",
        r.stderr
    );

    let r = run(&["status"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout
            .contains("read, publish (any, releases); read, publish (any, team-a)"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("default"), "{}", r.stdout);

    let reqs = server.requests();
    assert_eq!(reqs[0].target, "/v1/sts/device/e/k7mq/start");
    let start: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(start["access"], approved);
}

#[test]
fn login_without_a_namespace_sends_none() {
    let server = MockServer::start(vec![start_answer(), token_answer(REG_1, "rt-1")]);
    let env = Env::new(&server, "nons");
    let r = run(&["login", "--no-browser"], &env.vars());
    assert_eq!(r.code, 0, "{}", r.stderr);
    let start: serde_json::Value = serde_json::from_str(&server.requests()[0].body).unwrap();
    assert_eq!(
        start["access"],
        json!([{"ecosystem": "any", "actions": ["read"]}])
    );
}

#[test]
fn a_bad_namespace_stops_before_the_request() {
    let server = MockServer::start(vec![]);
    let env = Env::new(&server, "badns");
    for bad in ["Releases", "a_b", "ab", "rel-"] {
        let r = run(&["login", "--no-browser", "--namespace", bad], &env.vars());
        assert_eq!(r.code, 1, "{bad}");
        assert!(r.stderr.contains("bad namespace"), "{bad}: {}", r.stderr);
    }
    let mut args = vec!["login", "--no-browser"];
    let names: Vec<String> = (0..11).map(|i| format!("ns{i}x")).collect();
    for n in &names {
        args.extend(["--namespace", n.as_str()]);
    }
    let r = run(&args, &env.vars());
    assert_eq!(r.code, 1);
    assert!(r.stderr.contains("too many namespaces"), "{}", r.stderr);
    assert!(server.requests().is_empty());
}

/// Admin MCP session tokens (`aud = prego-admin-mcp`, `access` write or read, 900 s).
const ADM_W: &str = "eyJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJwcmVnby1hZG1pbi1tY3AiLCJhY2Nlc3MiOiJ3cml0ZSIsImlhdCI6MTAwMCwiZXhwIjoxOTAwfQ.c2ln";

fn admin_answer(access: &str, refresh: &str) -> MockResponse {
    MockResponse::json(
        200,
        &json!({
            "access_token": access, "token_type": "Bearer", "expires_in": 900,
            "refresh_token": refresh,
            "session": {
                "id": "dvs_02", "name": "prego-cli on laptop", "access": [],
                "idle_expires_at": 4_102_444_800i64, "expires_at": 4_102_444_800i64
            }
        })
        .to_string(),
    )
}

#[test]
fn admin_login_header_status_logout() {
    let server = MockServer::start(vec![
        start_answer(),
        admin_answer(ADM_W, "rt-a1"),
        MockResponse::json(200, "{}"),
    ]);
    let env = Env::new(&server, "admin");
    let vars = env.vars();

    let r = run(&["login", "--admin", "--write", "--no-browser"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("WXYZ-2345"), "{}", r.stderr);
    assert!(
        r.stderr
            .contains("Approve only if you ran prego login --admin --write yourself"),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr.contains("Admin session for tenant acme is ready."),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty());

    let r = run(&["status"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("admin write (tenant admin MCP)"),
        "{}",
        r.stdout
    );
    assert!(!r.stdout.contains("rt-a1") && !r.stdout.contains(ADM_W));

    // The token from the login is still fresh: no request, and only the JSON object on stdout.
    let r = run(&["mcp-header"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(
        r.stdout,
        format!(
            "{}\n",
            json!({ "Authorization": format!("Bearer {ADM_W}") })
        )
    );

    // A plain logout has no package session to end, and says that the admin session is still active.
    let r = run(&["logout"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("The admin session is still active. Run prego logout --admin to end it."),
        "{}",
        r.stderr
    );

    // The registry tools never use the admin session.
    let r = run(&["token"], &vars);
    assert_ne!(r.code, 0);
    assert!(!r.stdout.contains(ADM_W));

    let r = run(&["logout", "--admin"], &vars);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("The admin session is ended"),
        "{}",
        r.stderr
    );

    let r = run(&["mcp-header"], &vars);
    assert_eq!(r.code, 1);
    assert!(r.stdout.is_empty());
    assert!(r.stderr.contains("Run prego login --admin"), "{}", r.stderr);

    let reqs = server.requests();
    assert_eq!(reqs.len(), 3);
    let start: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(start["access"], json!([{ "admin": "write" }]));
    assert_eq!(reqs[2].target, "/v1/sts/device/e/k7mq/revoke");
    assert!(reqs[2].body.contains("rt-a1"), "{}", reqs[2].body);
}
