//! Device sessions for `prego login` (device authorization flow, RFC 8628). See `PROTOCOL.md` section 11.
//!
//! `prego login` starts a device request at `<sts>/v1/sts/device/e/<edge code>/start`, shows the user code,
//! and polls `.../token` until the person approves it in the console. The answer has a **session refresh
//! token** and a first registry token. The refresh token is kept in secure storage only ([`store`]), and
//! changes on every use: the new one is stored before the registry token is used.
//!
//! Clients use the session only when no workload identity and no `PREGO_API_KEY` is set
//! ([`crate::SourceKind::Device`]).
//!
//! `prego login --admin` makes an **admin session** (ADR-0064 section 4.2 P1, `tokens.md` 6c and 6e). It is kept
//! under its own keys, next to the package session, and it gives only admin MCP session tokens
//! (`aud = prego-admin-mcp`, 15 minutes), never a registry token. The registry tools never use it.

pub mod store;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{Config, STS_PATH};
use crate::env::Env;
use crate::error::Error;
use crate::http::{Http, Response};
use crate::secret::Secret;
use crate::sts::{self, send_rate_limited, RegistryToken};

pub use store::{open_store, SessionStore};

/// The secure storage of the sessions and the lock directory for refreshes.
#[derive(Clone)]
pub struct DeviceHandle {
    /// The secure storage.
    pub store: Arc<dyn SessionStore>,
    lock_dir: Option<PathBuf>,
}

impl DeviceHandle {
    /// Opens the secure storage of this computer ([`open_store`]).
    pub fn open(env: &dyn Env) -> Result<Self, Error> {
        Ok(DeviceHandle {
            store: Arc::from(open_store(env)?),
            lock_dir: store::lock_dir(env),
        })
    }

    /// A handle with a given store and lock directory. For tests.
    pub fn with_store(store: Arc<dyn SessionStore>, lock_dir: Option<PathBuf>) -> Self {
        DeviceHandle { store, lock_dir }
    }
}

impl fmt::Debug for DeviceHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceHandle({})", self.store.name())
    }
}

/// The `grant_type` of a device code poll (RFC 8628).
pub const DEVICE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// The `grant_type` of a session refresh.
pub const REFRESH_GRANT_TYPE: &str = "refresh_token";
/// The text when the STS ends a session (revoked, expired or reused).
pub const SESSION_ENDED: &str = "the login session ended; run prego login again";
/// The most registry tokens kept with a session (one per registry base URL).
const MAX_CACHED_TOKENS: usize = 4;
/// The audience of an admin MCP session token (`tokens.md` 6e).
pub const ADMIN_MCP_AUDIENCE: &str = "prego-admin-mcp";
/// The text when the STS ends an admin session.
pub const ADMIN_SESSION_ENDED: &str = "the admin session ended; run prego login --admin again";

/// The kind of a stored session: package access (`prego login`) or admin access (`prego login --admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Package,
    Admin,
}

/// One access item of a device request or a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access {
    /// `any`, `cargo`, `oci`, `go` or `npm`.
    pub ecosystem: String,
    /// The namespace. `None` means `default`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// `read`, `publish`, `delete`.
    pub actions: Vec<String>,
}

/// The most access items in one device request (`PROTOCOL.md` section 11.1).
pub const MAX_ACCESS_ITEMS: usize = 10;

/// Checks a namespace slug with the rule of the server: `^[a-z][a-z0-9-]{1,38}[a-z0-9]$` (3 to 40
/// characters, lower case letters, digits and `-`, a letter first, no `-` last).
pub fn check_namespace(ns: &str) -> Result<(), String> {
    let b = ns.as_bytes();
    let ok = (3..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[b.len() - 1] != b'-';
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad namespace `{ns}`: use 3 to 40 lower case letters, digits and `-`, a letter first and no `-` last"
        ))
    }
}

impl Access {
    /// What `prego login` asks for: read on every package type in namespace `default`, and publish with
    /// `--publish`.
    pub fn request(publish: bool) -> Vec<Access> {
        Self::request_for(publish, &[]).expect("no namespace is always valid")
    }

    /// What `prego login --namespace <ns>...` asks for: one item for each namespace, read on every package
    /// type, and publish with `--publish`. No namespace gives one item without a namespace (`default`).
    /// It checks each slug ([`check_namespace`]) and the item count ([`MAX_ACCESS_ITEMS`]) before the
    /// request. A namespace given two times gives one item.
    pub fn request_for(publish: bool, namespaces: &[String]) -> Result<Vec<Access>, String> {
        let mut actions = vec!["read".to_string()];
        if publish {
            actions.push("publish".to_string());
        }
        let item = |namespace: Option<String>| Access {
            ecosystem: "any".into(),
            namespace,
            actions: actions.clone(),
        };
        if namespaces.is_empty() {
            return Ok(vec![item(None)]);
        }
        let mut seen: Vec<&str> = Vec::new();
        for ns in namespaces {
            check_namespace(ns)?;
            if !seen.contains(&ns.as_str()) {
                seen.push(ns);
            }
        }
        if seen.len() > MAX_ACCESS_ITEMS {
            return Err(format!(
                "too many namespaces: {} (at most {MAX_ACCESS_ITEMS})",
                seen.len()
            ));
        }
        Ok(seen.into_iter().map(|ns| item(Some(ns.into()))).collect())
    }
}

/// The session data that `prego status` shows. It holds no token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// `dvs_...`.
    pub id: String,
    /// `<client> on <host>`, as the console shows it.
    #[serde(default)]
    pub name: Option<String>,
    /// The approved access.
    #[serde(default)]
    pub access: Vec<Access>,
    /// Unix time when the session ends if it is not used.
    pub idle_expires_at: i64,
    /// Unix time when the session ends in any case.
    pub expires_at: i64,
    /// `read` or `write` for an admin session (`prego login --admin`), else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_access: Option<String>,
}

/// The result of an approved login: the new session, and a warning when an older session of the same kind on this
/// computer could not be ended at the STS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Approved {
    /// The new session.
    pub info: SessionInfo,
    /// Set when the older session was replaced here but the STS did not confirm that it ended.
    pub warning: Option<String>,
}

/// The answer to `start`.
#[derive(Debug, Clone, Deserialize)]
pub struct DeviceCode {
    /// The code for the polls. Not shown to the person.
    pub device_code: String,
    /// The code the person types or confirms, `ABCD-EFGH`.
    pub user_code: String,
    /// The approval page.
    pub verification_uri: String,
    /// The approval page with the user code in it.
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    /// Seconds until the request expires.
    pub expires_in: i64,
    /// Seconds between polls.
    #[serde(default = "default_interval")]
    pub interval: u64,
}

fn default_interval() -> u64 {
    5
}

/// The stored session. Never printed: it holds the refresh token.
#[derive(Serialize, Deserialize)]
struct Record {
    refresh_token: String,
    session: SessionInfo,
    /// The keys of the registry tokens kept with the session.
    #[serde(default)]
    token_keys: Vec<String>,
}

/// One registry token kept with the session.
#[derive(Serialize, Deserialize)]
struct TokenRecord {
    token: String,
    expires_at: i64,
    lifetime: i64,
}

/// The token answer of a poll or a refresh.
#[derive(Deserialize)]
struct TokenAnswer {
    access_token: Option<String>,
    expires_in: Option<i64>,
    refresh_token: Option<String>,
    session: Option<SessionAnswer>,
}

#[derive(Deserialize)]
struct SessionAnswer {
    id: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    access: Option<Vec<Access>>,
    #[serde(default)]
    admin_access: Option<String>,
    idle_expires_at: i64,
    expires_at: i64,
}

#[derive(Deserialize)]
struct Failure {
    error: Option<String>,
    error_description: Option<String>,
}

fn failure(res: &Response) -> (Option<String>, Option<String>) {
    match serde_json::from_str::<Failure>(&res.body) {
        Ok(f) => (f.error, f.error_description),
        Err(_) => (None, None),
    }
}

/// The key of a session in the store: tenant and STS.
pub fn session_key(config: &Config) -> String {
    key_of(config, Kind::Package)
}

/// The key of the admin session in the store: tenant and STS.
pub fn admin_session_key(config: &Config) -> String {
    key_of(config, Kind::Admin)
}

fn key_of(config: &Config, kind: Kind) -> String {
    let prefix = match kind {
        Kind::Package => "session",
        Kind::Admin => "admin-session",
    };
    format!(
        "{prefix}:{}@{}",
        config.tenant,
        crate::config::store_url(&config.sts_url)
    )
}

fn token_key(config: &Config, kind: Kind, resource: Option<&str>) -> String {
    let prefix = match kind {
        Kind::Package => "token",
        Kind::Admin => "admin-token",
    };
    format!(
        "{prefix}:{}@{}#{:016x}",
        config.tenant,
        crate::config::store_url(&config.sts_url),
        store::fnv1a(resource.unwrap_or(""))
    )
}

/// `<sts origin>/v1/sts/device/e/<edge code>/<op>`.
pub fn device_url(config: &Config, op: &str) -> Result<String, Error> {
    let base = config.sts_url.strip_suffix(STS_PATH).ok_or_else(|| {
        Error::Config(format!(
            "the STS URL must end with {STS_PATH} for prego login: {}",
            config.sts_url
        ))
    })?;
    let code = config.edge_code.as_deref().ok_or_else(|| {
        // Same text as for registry tokens.
        config.token_url().err().unwrap_or(Error::Config(
            "the edge code of your tenant is not set".into(),
        ))
    })?;
    Ok(format!("{base}/v1/sts/device/e/{code}/{op}"))
}

/// Starts a device request.
pub fn start(
    http: &Http,
    config: &Config,
    client: &str,
    access: &[Access],
    sleep: &dyn Fn(Duration),
) -> Result<DeviceCode, Error> {
    start_body(
        http,
        config,
        &json!({ "client": client, "access": access }),
        sleep,
    )
}

/// Starts a device request for an admin session: `read`, or `write` with `write` true. The admin item is alone
/// in the request (`tokens.md` 6c).
pub fn start_admin(
    http: &Http,
    config: &Config,
    client: &str,
    write: bool,
    sleep: &dyn Fn(Duration),
) -> Result<DeviceCode, Error> {
    let access = if write { "write" } else { "read" };
    start_body(
        http,
        config,
        &json!({ "client": client, "access": [{ "admin": access }] }),
        sleep,
    )
}

fn start_body(
    http: &Http,
    config: &Config,
    body: &serde_json::Value,
    sleep: &dyn Fn(Duration),
) -> Result<DeviceCode, Error> {
    let url = device_url(config, "start")?;
    let res = send_rate_limited(|| http.post_json(&url, body), sleep)?;
    if res.status == 200 {
        return serde_json::from_str(&res.body)
            .map_err(|_| Error::BadResponse("the device start answer is not valid".into()));
    }
    Err(sts_error(&res, &config.tenant))
}

fn sts_error(res: &Response, tenant: &str) -> Error {
    let (code, description) = failure(res);
    if res.status == 429 {
        // A stop of the tenant (its usage limit, or the reads of a trial) has its own text: the retries do not
        // help, the person must wait for the reset or ask the owner.
        if let Some(d) = description
            .as_deref()
            .filter(|d| d.contains("usage limit") || d.contains("reads of its trial"))
        {
            return Error::Login(format!(
                "usage limit reached: {d}. Try again after the reset or ask the owner"
            ));
        }
        return Error::RateLimited {
            tenant: tenant.to_string(),
            retry_after: res.retry_after,
        };
    }
    Error::Sts {
        status: res.status,
        code,
        description,
    }
}

/// Polls until the person approves or denies the request, or it expires. On approval the session is
/// stored, and its data is returned.
pub fn wait_for_approval(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    code: &DeviceCode,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<Approved, Error> {
    wait(http, config, store, code, Kind::Package, now, sleep)
}

/// Like [`wait_for_approval`], for a request of [`start_admin`]. The admin session and its first admin MCP
/// session token are stored under the admin keys.
pub fn wait_for_admin_approval(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    code: &DeviceCode,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<Approved, Error> {
    wait(http, config, store, code, Kind::Admin, now, sleep)
}

fn wait(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    code: &DeviceCode,
    kind: Kind,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<Approved, Error> {
    let again = match kind {
        Kind::Package => "prego login",
        Kind::Admin => "prego login --admin",
    };
    let url = device_url(config, "token")?;
    let deadline = now() + code.expires_in.max(1);
    let mut interval = code.interval.max(1);
    loop {
        sleep(Duration::from_secs(interval));
        if now() > deadline {
            return Err(Error::Login(format!(
                "the login request expired before it was approved. Run {again} again"
            )));
        }
        let fields = [
            ("grant_type", DEVICE_GRANT_TYPE),
            ("device_code", code.device_code.as_str()),
        ];
        let sent_at = now();
        let res = send_rate_limited(|| http.post_form(&url, &fields), sleep)?;
        if res.status == 200 {
            // An older session of the same kind on this computer: the new one is stored first, then the old
            // one is ended at the STS (best effort) and its cached tokens are deleted. Else it stays live on the
            // server and counts against the session caps.
            let old = load_record(config, store, kind).ok().flatten();
            let (info, _) = save_answer(config, store, kind, &res, None, sent_at, None)?;
            let warning = old.and_then(|old| {
                let kept = token_key(config, kind, None);
                for k in old.token_keys.iter().filter(|k| **k != kept) {
                    let _ = store.delete(k);
                }
                revoke(http, config, &old.refresh_token, sleep)
                    .err()
                    .map(|e| {
                        format!(
                            "the older session {} was replaced on this computer, but Prego did not confirm that \
                             it ended ({e}). Revoke it in the console: Settings, Your sessions",
                            old.session.id
                        )
                    })
            });
            return Ok(Approved { info, warning });
        }
        match failure(&res).0.as_deref() {
            Some("authorization_pending") => {}
            Some("slow_down") => interval += 5,
            Some("expired_token") => {
                return Err(Error::Login(format!(
                    "the login request expired before it was approved. Run {again} again"
                )))
            }
            Some("access_denied") => {
                return Err(Error::Login(
                    "the login request was denied in the console".into(),
                ))
            }
            _ => return Err(sts_error(&res, &config.tenant)),
        }
    }
}

/// Stores a poll or refresh answer: first the new refresh token and the session, then the registry token.
/// `old` is the stored record of a refresh, for the fields that a refresh answer does not repeat.
fn save_answer(
    config: &Config,
    store: &dyn SessionStore,
    kind: Kind,
    res: &Response,
    resource: Option<&str>,
    sent_at: i64,
    old: Option<Record>,
) -> Result<(SessionInfo, RegistryToken), Error> {
    let answer: TokenAnswer = serde_json::from_str(&res.body)
        .map_err(|_| Error::BadResponse("body is not JSON".into()))?;
    let refresh_token = answer
        .refresh_token
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Error::BadResponse("no refresh_token".into()))?;
    let s = answer
        .session
        .ok_or_else(|| Error::BadResponse("no session".into()))?;
    let token = answer
        .access_token
        .filter(|t| !t.is_empty())
        .ok_or_else(|| Error::BadResponse("no access_token".into()))?;
    let lifetime = sts::lifetime(answer.expires_in, &token)
        .ok_or_else(|| Error::BadResponse("no expires_in".into()))?;
    let (old_name, old_access, old_admin, mut token_keys) = match old {
        Some(r) => (
            r.session.name,
            r.session.access,
            r.session.admin_access,
            r.token_keys,
        ),
        None => (None, Vec::new(), None, Vec::new()),
    };
    // The access of an admin session: the session answer, else the `access` claim of the admin MCP session
    // token (read without a signature check, for display only), else the stored value.
    let admin_access = match kind {
        Kind::Package => None,
        Kind::Admin => s
            .admin_access
            .or_else(|| {
                crate::jwt::unverified_claims(&token)
                    .and_then(|c| c.get("access")?.as_str().map(str::to_string))
            })
            .or(old_admin),
    };
    let info = SessionInfo {
        id: s.id,
        name: s.name.or(old_name),
        access: s.access.unwrap_or(old_access),
        idle_expires_at: s.idle_expires_at,
        expires_at: s.expires_at,
        admin_access,
    };
    let key = token_key(config, kind, resource);
    if !token_keys.contains(&key) {
        token_keys.push(key.clone());
    }
    // Keep the list short; the oldest entries are deleted.
    while token_keys.len() > MAX_CACHED_TOKENS {
        let gone = token_keys.remove(0);
        let _ = store.delete(&gone);
    }
    let record = Record {
        refresh_token,
        session: info.clone(),
        token_keys,
    };
    let text = serde_json::to_string(&record).map_err(|e| Error::Storage(e.to_string()))?;
    store
        .save(&key_of(config, kind), &text)
        .map_err(|e| Error::Storage(format!("cannot store the login session: {e}")))?;

    let t = RegistryToken::new(Secret::new(token), sent_at, lifetime);
    let cached = TokenRecord {
        token: t.token.expose().to_string(),
        expires_at: t.expires_at,
        lifetime: t.lifetime,
    };
    // The session is stored. A registry token that cannot be stored is only a lost cache entry.
    if let Ok(text) = serde_json::to_string(&cached) {
        let _ = store.save(&key, &text);
    }
    Ok((info, t))
}

fn load_record(
    config: &Config,
    store: &dyn SessionStore,
    kind: Kind,
) -> Result<Option<Record>, Error> {
    let Some(text) = store
        .load(&key_of(config, kind))
        .map_err(|e| Error::Storage(format!("cannot read the login session: {e}")))?
    else {
        return Ok(None);
    };
    serde_json::from_str(&text).map(Some).map_err(|_| {
        Error::Storage(match kind {
            Kind::Package => "the stored login session is not valid. Run prego login again".into(),
            Kind::Admin => {
                "the stored admin session is not valid. Run prego login --admin again".into()
            }
        })
    })
}

/// The stored session of `config`, if there is one.
pub fn status(config: &Config, store: &dyn SessionStore) -> Result<Option<SessionInfo>, Error> {
    Ok(load_record(config, store, Kind::Package)?.map(|r| r.session))
}

/// The stored admin session of `config`, if there is one.
pub fn admin_status(
    config: &Config,
    store: &dyn SessionStore,
) -> Result<Option<SessionInfo>, Error> {
    Ok(load_record(config, store, Kind::Admin)?.map(|r| r.session))
}

/// True if a session is stored for `config`. Only the package session counts: an admin session never gives
/// a registry token.
pub fn has_session(config: &Config, store: &dyn SessionStore) -> Result<bool, Error> {
    Ok(load_record(config, store, Kind::Package)?.is_some())
}

fn delete_all(
    config: &Config,
    store: &dyn SessionStore,
    kind: Kind,
    record: Option<&Record>,
) -> Result<(), String> {
    if let Some(r) = record {
        for k in &r.token_keys {
            store.delete(k)?;
        }
    }
    store.delete(&key_of(config, kind))
}

/// Returns a registry token from the session: a stored one that is still fresh, or a new one from a
/// refresh. A refresh runs under an exclusive lock, and the new refresh token is stored before the
/// registry token is returned.
pub fn registry_token(
    http: &Http,
    config: &Config,
    device: &DeviceHandle,
    resource: Option<&str>,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<RegistryToken, Error> {
    registry_token_inner(http, config, device, resource, false, now, sleep)
}

/// Like [`registry_token`], for the Docker credential helper. The token realm caps the token that it issues
/// at the expiry of this token, and Docker keeps the helper's secret for the whole command. So a stored token
/// is used only while at least half of its lifetime is left; else the session is refreshed. The token always
/// comes from the session (a poll or a refresh), never from the realm: the realm refuses its own tokens.
pub fn registry_token_for_docker(
    http: &Http,
    config: &Config,
    device: &DeviceHandle,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<RegistryToken, Error> {
    registry_token_inner(http, config, device, None, true, now, sleep)
}

fn registry_token_inner(
    http: &Http,
    config: &Config,
    device: &DeviceHandle,
    resource: Option<&str>,
    half_left: bool,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<RegistryToken, Error> {
    let store = device.store.as_ref();
    let _lock = store::refresh_lock(device.lock_dir.as_deref(), &session_key(config));
    let record = load_record(config, store, Kind::Package)?.ok_or_else(not_logged_in)?;

    let key = token_key(config, Kind::Package, resource);
    if let Ok(Some(text)) = store.load(&key) {
        if let Ok(t) = serde_json::from_str::<TokenRecord>(&text) {
            let t = RegistryToken {
                token: Secret::new(t.token),
                expires_at: t.expires_at,
                lifetime: t.lifetime,
            };
            let t_now = now();
            let enough_left = !half_left || t.expires_at - t_now >= t.lifetime / 2;
            if t.is_fresh(t_now) && enough_left {
                return Ok(t);
            }
        }
    }

    let url = config.token_url()?;
    let mut fields = vec![
        ("grant_type", REFRESH_GRANT_TYPE),
        ("refresh_token", record.refresh_token.as_str()),
    ];
    if let Some(r) = resource {
        fields.push(("resource", r));
    }
    let sent_at = now();
    let mut res = send_rate_limited(|| http.post_form(&url, &fields), sleep)?;
    if resource.is_some()
        && res.status == 400
        && failure(&res).0.as_deref() == Some("invalid_target")
    {
        // The STS refused the resource and did not use the refresh token. Ask once more without it.
        fields.pop();
        res = send_rate_limited(|| http.post_form(&url, &fields), sleep)?;
    }
    if res.status == 200 {
        return save_answer(
            config,
            store,
            Kind::Package,
            &res,
            resource,
            sent_at,
            Some(record),
        )
        .map(|(_, t)| t);
    }
    let (code, description) = failure(&res);
    // Only a 400 ends the session. A 401 invalid_grant is the ended trial of the tenant: the session stays,
    // and the person sees the text of the STS.
    if res.status == 400 && code.as_deref() == Some("invalid_grant") {
        let _ = delete_all(config, store, Kind::Package, Some(&record));
        return Err(Error::SessionEnded(
            description.unwrap_or_else(|| SESSION_ENDED.to_string()),
        ));
    }
    Err(sts_error(&res, &config.tenant))
}

/// Returns an admin MCP session token (`aud = prego-admin-mcp`, `tokens.md` 6e) from the admin session: a
/// stored one that is still fresh, or a new one from a refresh with `audience=prego-admin-mcp`. A refresh runs
/// under an exclusive lock, and the new refresh token is stored before the token is returned.
pub fn admin_mcp_token(
    http: &Http,
    config: &Config,
    device: &DeviceHandle,
    now: &dyn Fn() -> i64,
    sleep: &dyn Fn(Duration),
) -> Result<RegistryToken, Error> {
    let store = device.store.as_ref();
    let _lock = store::refresh_lock(device.lock_dir.as_deref(), &admin_session_key(config));
    let record = load_record(config, store, Kind::Admin)?.ok_or_else(not_logged_in_admin)?;

    let key = token_key(config, Kind::Admin, None);
    if let Ok(Some(text)) = store.load(&key) {
        if let Ok(t) = serde_json::from_str::<TokenRecord>(&text) {
            let t = RegistryToken {
                token: Secret::new(t.token),
                expires_at: t.expires_at,
                lifetime: t.lifetime,
            };
            if t.is_fresh(now()) {
                return Ok(t);
            }
        }
    }

    let url = config.token_url()?;
    let fields = [
        ("grant_type", REFRESH_GRANT_TYPE),
        ("refresh_token", record.refresh_token.as_str()),
        ("audience", ADMIN_MCP_AUDIENCE),
    ];
    let sent_at = now();
    let res = send_rate_limited(|| http.post_form(&url, &fields), sleep)?;
    if res.status == 200 {
        return save_answer(
            config,
            store,
            Kind::Admin,
            &res,
            None,
            sent_at,
            Some(record),
        )
        .map(|(_, t)| t);
    }
    let (code, description) = failure(&res);
    // As for a package session: only a 400 invalid_grant ends the session.
    if res.status == 400 && code.as_deref() == Some("invalid_grant") {
        let _ = delete_all(config, store, Kind::Admin, Some(&record));
        let text = match description {
            Some(d) if !d.contains("run prego login again") => d,
            _ => ADMIN_SESSION_ENDED.to_string(),
        };
        return Err(Error::SessionEnded(text));
    }
    Err(sts_error(&res, &config.tenant))
}

/// The error when no admin session is stored.
pub fn not_logged_in_admin() -> Error {
    Error::Login("you have no admin session. Run prego login --admin".into())
}

/// The error when no session is stored.
pub fn not_logged_in() -> Error {
    Error::Login("you are not logged in. Run prego login, or set PREGO_API_KEY".into())
}

/// What `prego logout` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logout {
    /// No session was stored.
    NoSession,
    /// The STS ended the session, and the local data is deleted.
    Revoked,
    /// The STS call failed (the text says why). The local data is deleted all the same.
    LocalOnly(String),
}

/// Ends the session at the STS and deletes the local data. The local data is deleted also when the STS call
/// fails.
pub fn logout(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    sleep: &dyn Fn(Duration),
) -> Result<Logout, Error> {
    logout_kind(http, config, store, Kind::Package, sleep)
}

/// Like [`logout`], for the admin session.
pub fn admin_logout(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    sleep: &dyn Fn(Duration),
) -> Result<Logout, Error> {
    logout_kind(http, config, store, Kind::Admin, sleep)
}

/// Ends the session of `refresh_token` at the STS (`/revoke`, RFC 7009 shape).
fn revoke(
    http: &Http,
    config: &Config,
    refresh_token: &str,
    sleep: &dyn Fn(Duration),
) -> Result<(), Error> {
    let url = device_url(config, "revoke")?;
    let fields = [("refresh_token", refresh_token)];
    let res = sts::send_with_retry(|| http.post_form(&url, &fields), sleep)?;
    if res.status == 200 {
        Ok(())
    } else {
        Err(sts_error(&res, &config.tenant))
    }
}

fn logout_kind(
    http: &Http,
    config: &Config,
    store: &dyn SessionStore,
    kind: Kind,
    sleep: &dyn Fn(Duration),
) -> Result<Logout, Error> {
    let Some(record) = load_record(config, store, kind)? else {
        return Ok(Logout::NoSession);
    };
    let remote = revoke(http, config, &record.refresh_token, sleep);
    delete_all(config, store, kind, Some(&record))
        .map_err(|e| Error::Storage(format!("cannot delete the login session: {e}")))?;
    Ok(match remote {
        Ok(()) => Logout::Revoked,
        Err(e) => Logout::LocalOnly(e.to_string()),
    })
}

#[cfg(test)]
mod tests;
