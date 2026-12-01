use std::cell::Cell;
use std::sync::Arc;

use super::store::MemStore;
use super::*;
use crate::testing::{MockResponse, MockServer};

fn config(server: &MockServer) -> Config {
    Config {
        tenant: "acme".into(),
        sts_url: format!("{}/v1/sts/token", server.base_url()),
        edge_code: Some("k7mq".into()),
        audience: crate::DEFAULT_AUDIENCE.into(),
        source: crate::SourceChoice::Auto,
        ca_file: None,
    }
}

fn http() -> Http {
    Http::new("test")
}

fn no_sleep(_: Duration) {}

fn start_answer() -> MockResponse {
    MockResponse::json(
        200,
        r#"{"device_code":"dc-1","user_code":"ABCD-EFGH","verification_uri":"https://console.example.test/device","verification_uri_complete":"https://console.example.test/device?code=ABCD-EFGH","expires_in":300,"interval":5}"#,
    )
}

fn token_answer(access: &str, refresh: &str, with_details: bool) -> MockResponse {
    let session = if with_details {
        r#"{"id":"dvs_1","name":"prego-cli on laptop","access":[{"ecosystem":"any","namespace":"default","actions":["read"]}],"idle_expires_at":1604800,"expires_at":3592000}"#
    } else {
        r#"{"id":"dvs_1","idle_expires_at":1700000,"expires_at":3592000}"#
    };
    MockResponse::json(
        200,
        &format!(
            r#"{{"access_token":"{access}","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":900,"refresh_token":"{refresh}","session":{session}}}"#
        ),
    )
}

fn error(status: u16, code: &str) -> MockResponse {
    MockResponse::json(
        status,
        &format!(r#"{{"error":"{code}","error_description":"text for {code}"}}"#),
    )
}

/// A handle with its own lock directory. The directory is removed when the returned guard is dropped.
fn handle(store: &Arc<MemStore>) -> (DeviceHandle, crate::testing::TempDir) {
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = crate::testing::TempDir::new(&format!("prego-lock-test-{n}"));
    (
        DeviceHandle::with_store(store.clone(), Some(dir.to_path_buf())),
        dir,
    )
}

fn refresh_token_in(store: &MemStore, config: &Config) -> String {
    let text = store.load(&session_key(config)).unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    v["refresh_token"].as_str().unwrap().to_string()
}

/// Logs in through the mock: start, then one poll that gives the session.
fn logged_in(server: &MockServer, store: &MemStore) -> Config {
    let cfg = config(server);
    let code = start(
        &http(),
        &cfg,
        "prego-cli/test",
        &Access::request(false),
        &no_sleep,
    )
    .unwrap();
    wait_for_approval(&http(), &cfg, store, &code, &|| 1_000_000, &no_sleep).unwrap();
    cfg
}

#[test]
fn login_sends_the_wire_shapes_and_stores_the_session() {
    let server = MockServer::start(vec![
        start_answer(),
        error(400, "authorization_pending"),
        error(400, "slow_down"),
        token_answer("reg-1", "rt-1", true),
    ]);
    let store = MemStore::default();
    let cfg = config(&server);
    let code = start(
        &http(),
        &cfg,
        "prego-cli/0.7.0",
        &Access::request(true),
        &no_sleep,
    )
    .unwrap();
    assert_eq!(code.user_code, "ABCD-EFGH");
    assert_eq!(code.interval, 5);

    let slept = Cell::new(Vec::new());
    let sleep = |d: Duration| {
        let mut v = slept.take();
        v.push(d.as_secs());
        slept.set(v);
    };
    let info = wait_for_approval(&http(), &cfg, &store, &code, &|| 1_000_000, &sleep)
        .unwrap()
        .info;
    assert_eq!(info.id, "dvs_1");
    assert_eq!(info.name.as_deref(), Some("prego-cli on laptop"));
    // slow_down adds 5 s to the interval.
    assert_eq!(slept.take(), vec![5, 5, 10]);
    assert_eq!(refresh_token_in(&store, &cfg), "rt-1");

    let reqs = server.requests();
    assert_eq!(reqs[0].target, "/v1/sts/device/e/k7mq/start");
    assert_eq!(
        reqs[0].header("content-type").as_deref(),
        Some("application/json")
    );
    let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"client":"prego-cli/0.7.0","access":[{"ecosystem":"any","actions":["read","publish"]}]})
    );
    // The edge code picks the tenant: no `tenant` in the start body.
    assert!(body.get("tenant").is_none());
    for r in &reqs[1..] {
        assert_eq!(r.target, "/v1/sts/device/e/k7mq/token");
        let form = r.form();
        assert_eq!(form["grant_type"], DEVICE_GRANT_TYPE);
        assert_eq!(form["device_code"], "dc-1");
    }
    assert_eq!(status(&cfg, &store).unwrap().unwrap(), info);
}

#[test]
fn denied_and_expired_requests_stop() {
    let server = MockServer::start(vec![
        start_answer(),
        error(400, "access_denied"),
        start_answer(),
        error(400, "expired_token"),
    ]);
    let store = MemStore::default();
    let cfg = config(&server);
    for want in ["denied in the console", "expired before it was approved"] {
        let code = start(&http(), &cfg, "c", &Access::request(false), &no_sleep).unwrap();
        let e = wait_for_approval(&http(), &cfg, &store, &code, &|| 0, &no_sleep).unwrap_err();
        assert!(e.to_string().contains(want), "{e}");
    }
    assert!(status(&cfg, &store).unwrap().is_none());
}

#[test]
fn polls_stop_at_the_request_expiry() {
    let server = MockServer::start(vec![start_answer()]);
    let store = MemStore::default();
    let cfg = config(&server);
    let code = start(&http(), &cfg, "c", &Access::request(false), &no_sleep).unwrap();
    let clock = Cell::new(0);
    let now = || {
        clock.set(clock.get() + 400);
        clock.get()
    };
    let e = wait_for_approval(&http(), &cfg, &store, &code, &now, &no_sleep).unwrap_err();
    assert!(e.to_string().contains("expired"), "{e}");
    assert_eq!(server.requests().len(), 1);
}

#[test]
fn start_rate_limit_is_a_429_error() {
    let limited = || error(429, "rate_limited").with_header("Retry-After", "7");
    let server = MockServer::start(vec![limited(), limited(), limited()]);
    let e = start(
        &http(),
        &config(&server),
        "c",
        &Access::request(false),
        &no_sleep,
    )
    .unwrap_err();
    assert!(
        matches!(
            e,
            Error::RateLimited {
                retry_after: Some(7),
                ..
            }
        ),
        "{e:?}"
    );
}

#[test]
fn a_usage_limit_stop_during_the_poll_ends_the_login_with_its_own_text() {
    let stop = || {
        MockResponse::json(
            429,
            r#"{"error":"rate_limited","error_description":"tenant acme has reached its usage limit for this month; it resets on 2026-12-01"}"#,
        )
        .with_header("Retry-After", "3600")
    };
    let server = MockServer::start(vec![start_answer(), stop(), stop(), stop()]);
    let cfg = config(&server);
    let store = MemStore::default();
    let code = start(&http(), &cfg, "c", &Access::request(false), &no_sleep).unwrap();
    let e = wait_for_approval(&http(), &cfg, &store, &code, &|| 1_000_000, &no_sleep).unwrap_err();
    assert_eq!(
        e.to_string(),
        "prego: usage limit reached: tenant acme has reached its usage limit for this month; it resets on \
         2026-12-01. Try again after the reset or ask the owner."
    );
    assert!(store.0.lock().unwrap().is_empty());
}

#[test]
fn refresh_rotates_and_keeps_fresh_tokens() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        token_answer("reg-2", "rt-2", false),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    let res = "https://cargo.example.test/t/acme/default/";

    // The poll's token has no resource. A token for a resource needs a refresh.
    let t = registry_token(&http(), &cfg, &device, Some(res), &|| 1_000_100, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-2");
    assert_eq!(t.expires_at, 1_000_100 + 900);
    // The new refresh token is stored; name and access stay from the login.
    assert_eq!(refresh_token_in(&store, &cfg), "rt-2");
    let info = status(&cfg, store.as_ref()).unwrap().unwrap();
    assert_eq!(info.name.as_deref(), Some("prego-cli on laptop"));
    assert_eq!(info.access.len(), 1);
    assert_eq!(info.idle_expires_at, 1_700_000);

    // Both tokens are fresh now: no more requests.
    let t = registry_token(&http(), &cfg, &device, Some(res), &|| 1_000_200, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-2");
    let t = registry_token(&http(), &cfg, &device, None, &|| 1_000_200, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-1");

    let reqs = server.requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].target, "/v1/sts/token/e/k7mq");
    let form = reqs[2].form();
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["refresh_token"], "rt-1");
    assert_eq!(form["resource"], res);
    // The session picks the tenant.
    assert!(!form.contains_key("tenant"));
}

#[test]
fn an_expired_token_is_refreshed() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        token_answer("reg-2", "rt-2", false),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    // 900 s lifetime, 60 s margin: fresh until 1_000_840.
    let t = registry_token(&http(), &cfg, &device, None, &|| 1_000_840, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-2");
    assert_eq!(server.requests().len(), 3);
}

#[test]
fn an_ended_session_is_deleted() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        MockResponse::json(
            400,
            r#"{"error":"invalid_grant","error_description":"the login session ended; run prego login again"}"#,
        ),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    let e =
        registry_token(&http(), &cfg, &device, Some("r"), &|| 1_000_000, &no_sleep).unwrap_err();
    assert_eq!(
        e.to_string(),
        "prego: the login session ended; run prego login again."
    );
    assert!(store.0.lock().unwrap().is_empty());
    let e = registry_token(&http(), &cfg, &device, None, &|| 1_000_000, &no_sleep).unwrap_err();
    assert!(e.to_string().contains("not logged in"), "{e}");
}

#[test]
fn an_ended_trial_keeps_the_session() {
    let trial =
        "trial ended for tenant acme; an owner can choose a plan at https://app.prego.k8skill.com";
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        MockResponse::json(
            401,
            &format!(r#"{{"error":"invalid_grant","error_description":"{trial}"}}"#),
        ),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    let e =
        registry_token(&http(), &cfg, &device, Some("r"), &|| 1_000_000, &no_sleep).unwrap_err();
    assert!(e.to_string().contains(trial), "{e}");
    // Only a 400 ends the session.
    assert_eq!(refresh_token_in(&store, &cfg), "rt-1");
    assert!(status(&cfg, store.as_ref()).unwrap().is_some());
}

#[test]
fn docker_gets_a_session_token_with_half_its_lifetime_left() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        token_answer("reg-2", "rt-2", false),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    // reg-1: 900 s from 1_000_000. 500 s left is more than half: no request.
    let t = registry_token_for_docker(&http(), &cfg, &device, &|| 1_000_400, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-1");
    assert_eq!(server.requests().len(), 2);
    // 400 s left: still fresh for the other tools, but Docker gets a new token from a session refresh.
    let t = registry_token(&http(), &cfg, &device, None, &|| 1_000_500, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-1");
    let t = registry_token_for_docker(&http(), &cfg, &device, &|| 1_000_500, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "reg-2");
    let reqs = server.requests();
    assert_eq!(reqs.len(), 3);
    assert_eq!(reqs[2].target, "/v1/sts/token/e/k7mq");
    assert_eq!(reqs[2].form()["grant_type"], "refresh_token");
    assert_eq!(reqs[2].form()["refresh_token"], "rt-1");
    assert!(!reqs[2].form().contains_key("resource"));
}

#[test]
fn logout_revokes_and_deletes() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        MockResponse::json(200, "{}"),
    ]);
    let store = MemStore::default();
    let cfg = logged_in(&server, &store);
    assert_eq!(
        logout(&http(), &cfg, &store, &no_sleep).unwrap(),
        Logout::Revoked
    );
    assert!(store.0.lock().unwrap().is_empty());
    let reqs = server.requests();
    assert_eq!(reqs[2].target, "/v1/sts/device/e/k7mq/revoke");
    assert_eq!(reqs[2].form()["refresh_token"], "rt-1");
    assert_eq!(
        logout(&http(), &cfg, &store, &no_sleep).unwrap(),
        Logout::NoSession
    );
}

#[test]
fn logout_deletes_local_data_when_the_sts_fails() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        MockResponse::json(503, ""),
        MockResponse::json(503, ""),
        MockResponse::json(503, ""),
    ]);
    let store = MemStore::default();
    let cfg = logged_in(&server, &store);
    let out = logout(&http(), &cfg, &store, &no_sleep).unwrap();
    assert!(matches!(out, Logout::LocalOnly(_)), "{out:?}");
    assert!(store.0.lock().unwrap().is_empty());
}

#[test]
fn no_edge_code_stops_before_any_request() {
    let server = MockServer::start(vec![]);
    let mut cfg = config(&server);
    cfg.edge_code = None;
    let e = start(&http(), &cfg, "c", &Access::request(false), &no_sleep).unwrap_err();
    assert!(e.to_string().contains("edge code"), "{e}");
    assert!(server.requests().is_empty());
}

#[test]
fn stored_record_debug_and_errors_hold_no_token() {
    let server = MockServer::start(vec![start_answer(), token_answer("reg-1", "rt-1", true)]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let (device, _lock) = handle(&store);
    let shown = format!("{device:?} {:?}", status(&cfg, store.as_ref()).unwrap());
    assert!(
        !shown.contains("rt-1") && !shown.contains("reg-1"),
        "{shown}"
    );
}

#[test]
fn a_session_keeps_its_key_on_either_control_host_name() {
    // ADR-0054: a session from `prego login` on the sts name stays valid when the STS URL is on the api name.
    let with = |url: &str| Config {
        tenant: "acme".into(),
        sts_url: url.into(),
        edge_code: Some("k7mq".into()),
        audience: crate::DEFAULT_AUDIENCE.into(),
        source: crate::SourceChoice::Auto,
        ca_file: None,
    };
    let api = with("https://api.prego.k8skill.com/v1/sts/token");
    let sts = with("https://sts.prego.k8skill.com/v1/sts/token");
    assert_eq!(session_key(&api), session_key(&sts));
    assert_eq!(
        session_key(&sts),
        "session:acme@https://sts.prego.k8skill.com/v1/sts/token"
    );
    assert_eq!(
        token_key(&api, Kind::Package, Some("r")),
        token_key(&sts, Kind::Package, Some("r"))
    );
    assert_eq!(admin_session_key(&api), admin_session_key(&sts));
    let other = with("https://sts.example.test/v1/sts/token");
    assert_ne!(session_key(&other), session_key(&sts));
    // Requests still go to the configured name.
    assert_eq!(
        device_url(&api, "token").unwrap(),
        "https://api.prego.k8skill.com/v1/sts/device/e/k7mq/token"
    );
}

#[test]
fn request_without_a_namespace_keeps_the_old_body() {
    let v = serde_json::to_value(Access::request(true)).unwrap();
    assert_eq!(
        v,
        serde_json::json!([{"ecosystem": "any", "actions": ["read", "publish"]}])
    );
    assert_eq!(
        Access::request_for(false, &[]).unwrap(),
        Access::request(false)
    );
}

#[test]
fn request_for_namespaces_sends_one_item_each() {
    let ns = vec!["releases".to_string(), "team-a".into(), "releases".into()];
    let v = serde_json::to_value(Access::request_for(true, &ns).unwrap()).unwrap();
    assert_eq!(
        v,
        serde_json::json!([
            {"ecosystem": "any", "namespace": "releases", "actions": ["read", "publish"]},
            {"ecosystem": "any", "namespace": "team-a", "actions": ["read", "publish"]}
        ])
    );
}

#[test]
fn request_for_checks_the_slug_and_the_count() {
    for good in ["default", "abc", "a1-b2", &format!("a{}", "b".repeat(39))] {
        check_namespace(good).unwrap();
    }
    for bad in [
        "",
        "ab",
        "Releases",
        "1abc",
        "abc-",
        "-abc",
        "a_bc",
        "a/b",
        "a.b",
        "abc ",
        &format!("a{}", "b".repeat(40)),
    ] {
        let e = Access::request_for(false, &[bad.to_string()]).unwrap_err();
        assert!(e.contains("bad namespace"), "{bad}: {e}");
    }
    let ten: Vec<String> = (0..10).map(|i| format!("ns{i}x")).collect();
    assert_eq!(Access::request_for(false, &ten).unwrap().len(), 10);
    let mut eleven = ten.clone();
    eleven.push("ns10x".into());
    let e = Access::request_for(false, &eleven).unwrap_err();
    assert!(e.contains("too many namespaces: 11"), "{e}");
}

fn admin_answer(access: &str, refresh: &str) -> MockResponse {
    MockResponse::json(
        200,
        &format!(
            r#"{{"access_token":"{access}","token_type":"Bearer","expires_in":900,"refresh_token":"{refresh}","session":{{"id":"dvs_9","name":"prego-cli on laptop","access":[],"idle_expires_at":1086400,"expires_at":1604800}}}}"#
        ),
    )
}

/// An admin MCP session token with `access = read` (claims read without a signature check).
const ADMIN_READ: &str = "eyJhbGciOiJFUzI1NiJ9.eyJhdWQiOiJwcmVnby1hZG1pbi1tY3AiLCJhY2Nlc3MiOiJyZWFkIiwiaWF0IjoxMDAwLCJleHAiOjE5MDB9.c2ln";

#[test]
fn an_admin_session_is_kept_apart_and_refreshes_with_the_admin_audience() {
    let server = MockServer::start(vec![
        start_answer(),
        admin_answer(ADMIN_READ, "rt-a1"),
        admin_answer("adm-2", "rt-a2"),
        MockResponse::json(
            400,
            r#"{"error":"invalid_grant","error_description":"the login session ended; run prego login again"}"#,
        ),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = config(&server);
    let code = start_admin(&http(), &cfg, "prego-cli/test", true, &no_sleep).unwrap();
    let info = wait_for_admin_approval(
        &http(),
        &cfg,
        store.as_ref(),
        &code,
        &|| 1_000_000,
        &no_sleep,
    )
    .unwrap()
    .info;
    // The approval narrowed write to read: the token claim tells.
    assert_eq!(info.admin_access.as_deref(), Some("read"));
    assert!(info.access.is_empty());

    // Stored under the admin keys only: no package session, so the registry tools do not use it.
    assert!(store.load(&admin_session_key(&cfg)).unwrap().is_some());
    assert!(!has_session(&cfg, store.as_ref()).unwrap());
    assert!(status(&cfg, store.as_ref()).unwrap().is_none());
    assert_eq!(
        admin_status(&cfg, store.as_ref())
            .unwrap()
            .unwrap()
            .admin_access
            .as_deref(),
        Some("read")
    );

    let (device, _lock) = handle(&store);
    // Fresh: no request.
    let t = admin_mcp_token(&http(), &cfg, &device, &|| 1_000_100, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), ADMIN_READ);
    // Past the margin: a refresh with the admin audience.
    let t = admin_mcp_token(&http(), &cfg, &device, &|| 1_000_840, &no_sleep).unwrap();
    assert_eq!(t.token.expose(), "adm-2");
    // The stored access stays when the new token has no claim.
    assert_eq!(
        admin_status(&cfg, store.as_ref())
            .unwrap()
            .unwrap()
            .admin_access
            .as_deref(),
        Some("read")
    );
    // The end of the session deletes it, with the admin text.
    let e = admin_mcp_token(&http(), &cfg, &device, &|| 1_002_000, &no_sleep).unwrap_err();
    assert_eq!(
        e.to_string(),
        "prego: the admin session ended; run prego login --admin again."
    );
    assert!(store.0.lock().unwrap().is_empty());
    let e = admin_mcp_token(&http(), &cfg, &device, &|| 1_002_000, &no_sleep).unwrap_err();
    assert!(e.to_string().contains("prego login --admin"), "{e}");

    let reqs = server.requests();
    assert_eq!(reqs.len(), 4);
    let body: serde_json::Value = serde_json::from_str(&reqs[0].body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"client":"prego-cli/test","access":[{"admin":"write"}]})
    );
    let form = reqs[2].form();
    assert_eq!(reqs[2].target, "/v1/sts/token/e/k7mq");
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["refresh_token"], "rt-a1");
    assert_eq!(form["audience"], "prego-admin-mcp");
    assert!(!form.contains_key("resource"));
    assert_eq!(reqs[3].form()["refresh_token"], "rt-a2");
}

#[test]
fn admin_logout_leaves_the_package_session() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        start_answer(),
        admin_answer("adm-1", "rt-a1"),
        MockResponse::json(200, "{}"),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    let code = start_admin(&http(), &cfg, "c", false, &no_sleep).unwrap();
    wait_for_admin_approval(
        &http(),
        &cfg,
        store.as_ref(),
        &code,
        &|| 1_000_000,
        &no_sleep,
    )
    .unwrap();
    assert_eq!(
        admin_logout(&http(), &cfg, store.as_ref(), &no_sleep).unwrap(),
        Logout::Revoked
    );
    assert!(admin_status(&cfg, store.as_ref()).unwrap().is_none());
    assert_eq!(refresh_token_in(&store, &cfg), "rt-1");
    let reqs = server.requests();
    assert_eq!(reqs[4].form()["refresh_token"], "rt-a1");
    assert_eq!(
        admin_logout(&http(), &cfg, store.as_ref(), &no_sleep).unwrap(),
        Logout::NoSession
    );
}

#[test]
fn a_new_login_ends_the_older_session_of_the_same_kind() {
    let server = MockServer::start(vec![
        start_answer(),
        token_answer("reg-1", "rt-1", true),
        start_answer(),
        admin_answer("adm-1", "rt-a1"),
        start_answer(),
        admin_answer("adm-2", "rt-a2"),
        MockResponse::json(200, "{}"),
        start_answer(),
        token_answer("reg-2", "rt-2", true),
        MockResponse::json(500, r#"{"error":"server_error"}"#),
        MockResponse::json(500, r#"{"error":"server_error"}"#),
        MockResponse::json(500, r#"{"error":"server_error"}"#),
    ]);
    let store = Arc::new(MemStore::default());
    let cfg = logged_in(&server, &store);
    // The first admin login: no older admin session, nothing to end. The package session is another kind.
    let code = start_admin(&http(), &cfg, "c", false, &no_sleep).unwrap();
    let a = wait_for_admin_approval(
        &http(),
        &cfg,
        store.as_ref(),
        &code,
        &|| 1_000_000,
        &no_sleep,
    )
    .unwrap();
    assert_eq!(a.warning, None);
    // A second admin login: the new session is stored, then the older one is ended at the STS.
    let code = start_admin(&http(), &cfg, "c", true, &no_sleep).unwrap();
    let a = wait_for_admin_approval(
        &http(),
        &cfg,
        store.as_ref(),
        &code,
        &|| 1_000_000,
        &no_sleep,
    )
    .unwrap();
    assert_eq!(a.warning, None);
    let reqs = server.requests();
    assert_eq!(reqs.len(), 7);
    assert_eq!(reqs[6].target, "/v1/sts/device/e/k7mq/revoke");
    assert_eq!(reqs[6].form()["refresh_token"], "rt-a1");
    let text = store.load(&admin_session_key(&cfg)).unwrap().unwrap();
    assert!(text.contains("rt-a2") && !text.contains("rt-a1"));
    // The package session is not touched by the admin logins.
    assert_eq!(refresh_token_in(&store, &cfg), "rt-1");

    // A second package login whose revoke fails: the new session stays, with a warning only.
    let code = start(&http(), &cfg, "c", &Access::request(false), &no_sleep).unwrap();
    let a = wait_for_approval(
        &http(),
        &cfg,
        store.as_ref(),
        &code,
        &|| 1_000_000,
        &no_sleep,
    )
    .unwrap();
    assert_eq!(refresh_token_in(&store, &cfg), "rt-2");
    let w = a.warning.expect("a warning");
    assert!(
        w.contains("dvs_1") && w.contains("Settings, Your sessions"),
        "{w}"
    );
    assert!(!w.contains("rt-1"), "{w}");
    assert_eq!(server.requests()[9].form()["refresh_token"], "rt-1");
}
