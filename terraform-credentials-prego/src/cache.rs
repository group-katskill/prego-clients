//! The short registry token, cached in `$XDG_RUNTIME_DIR/prego/` (a per-user folder in memory that the system
//! clears at log out and at boot). One `init` or `plan` can ask for the token many times; the cache keeps that to
//! one STS request for each token lifetime.
//!
//! Rules: Linux and other Unix systems only; the folder is made 0700, each file 0600, and the cache is used only if
//! the folder and the file belong to this user, are not symbolic links and have those modes. The file name is a hash
//! of the host and the settings, so a change of tenant, source or API key gives a new file. With no
//! `XDG_RUNTIME_DIR` (macOS, Windows, most CI), nothing is cached.

use std::path::{Path, PathBuf};

use prego_auth::{Config, Env};
use sha2::{Digest, Sha256};

/// The settings and environment variables that choose the identity. Their values go into the hash only.
const IDENTITY_VARS: [&str; 7] = [
    "PREGO_API_KEY",
    "PREGO_TOKEN_FILE",
    "PREGO_SVID_FILE",
    "PREGO_ID_TOKEN",
    "SPIFFE_ENDPOINT_SOCKET",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "PREGO_SOURCE",
];

/// The cache key: the first 32 hex characters of a SHA-256 of the host, the settings and the identity variables.
pub fn key(host: &str, config: &Config, env: &dyn Env) -> String {
    let mut h = Sha256::new();
    let mut add = |s: &str| {
        h.update(s.as_bytes());
        h.update([0]);
    };
    add("terraform-credentials-prego/1");
    add(host);
    add(&config.tenant);
    add(&config.sts_url);
    add(config.edge_code.as_deref().unwrap_or(""));
    add(&config.audience);
    add(&format!("{:?}", config.source));
    for v in IDENTITY_VARS {
        add(&env.var(v).unwrap_or_default());
    }
    h.finalize()
        .iter()
        .take(16)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// `$XDG_RUNTIME_DIR/prego`, or `None` (no cache) when the variable is not set or not an absolute path, or on a
/// system that is not Unix.
pub fn dir(env: &dyn Env) -> Option<PathBuf> {
    if !cfg!(unix) {
        return None;
    }
    let base = PathBuf::from(env.var("XDG_RUNTIME_DIR")?);
    base.is_absolute().then(|| base.join("prego"))
}

fn file(dir: &Path, key: &str) -> PathBuf {
    dir.join(format!("tf-{key}.json"))
}

/// The cached token if it is still fresh at `now`.
pub fn load(dir: &Path, key: &str, now: i64) -> Option<String> {
    let path = file(dir, key);
    if !private(dir, 0o700) || !private(&path, 0o600) {
        return None;
    }
    let text = std::fs::read_to_string(&path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let until = v["fresh_until"].as_i64()?;
    let token = v["token"].as_str()?;
    (now < until && !token.is_empty()).then(|| token.to_string())
}

/// Stores the token until `fresh_until` (the expiry minus a margin). A token that is not fresh is not stored.
pub fn save(dir: &Path, key: &str, token: &str, fresh_until: i64) -> Result<(), String> {
    imp::save(dir, &file(dir, key), token, fresh_until)
}

/// `true` if `path` is not a symbolic link, belongs to this user and has exactly `mode` (permission bits).
fn private(path: &Path, mode: u32) -> bool {
    imp::private(path, mode)
}

#[cfg(unix)]
mod imp {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    /// The user ID of this process, from `/proc/self` (Linux). `None` elsewhere: then nothing is cached.
    fn my_uid() -> Option<u32> {
        std::fs::metadata("/proc/self").ok().map(|m| m.uid())
    }

    pub fn private(path: &Path, mode: u32) -> bool {
        let (Some(uid), Ok(m)) = (my_uid(), std::fs::symlink_metadata(path)) else {
            return false;
        };
        !m.file_type().is_symlink() && m.uid() == uid && m.mode() & 0o7777 == mode
    }

    pub fn save(dir: &Path, path: &Path, token: &str, fresh_until: i64) -> Result<(), String> {
        my_uid().ok_or("no user ID")?;
        if std::fs::symlink_metadata(dir).is_err() {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(dir)
                .map_err(|e| e.to_string())?;
        }
        if !private(dir, 0o700) {
            return Err(format!(
                "{}: not a private folder of this user",
                dir.display()
            ));
        }
        let tmp = dir.join(format!(
            ".{}.{}.tmp",
            path.file_name().and_then(|n| n.to_str()).unwrap_or("tf"),
            std::process::id()
        ));
        let body = serde_json::json!({ "token": token, "fresh_until": fresh_until }).to_string();
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| e.to_string())?;
        let written = f.write_all(body.as_bytes()).and_then(|()| f.sync_all());
        drop(f);
        if let Err(e) = written.and_then(|()| std::fs::rename(&tmp, path)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }
}

#[cfg(not(unix))]
mod imp {
    use std::path::Path;

    pub fn private(_: &Path, _: u32) -> bool {
        false
    }

    pub fn save(_: &Path, _: &Path, _: &str, _: i64) -> Result<(), String> {
        Err("no token cache on this system".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use prego_auth::{MapEnv, SourceChoice};

    fn config(tenant: &str) -> Config {
        Config {
            tenant: tenant.into(),
            sts_url: "https://api.prego.k8skill.com/v1/sts/token".into(),
            edge_code: Some("k7mq".into()),
            audience: "prego.k8skill.com".into(),
            source: SourceChoice::Auto,
            ca_file: None,
        }
    }

    #[test]
    fn the_key_changes_with_the_identity() {
        let env = MapEnv::new().with("PREGO_API_KEY", "prk_a");
        let a = key("tf.prego.k8skill.com", &config("acme"), &env);
        assert_eq!(a.len(), 32);
        assert_eq!(a, key("tf.prego.k8skill.com", &config("acme"), &env));
        assert_ne!(a, key("tf.prego.k8skill.com", &config("other"), &env));
        assert_ne!(
            a,
            key("tf-staging.prego.k8skill.com", &config("acme"), &env)
        );
        let env2 = MapEnv::new().with("PREGO_API_KEY", "prk_b");
        assert_ne!(a, key("tf.prego.k8skill.com", &config("acme"), &env2));
        assert!(!a.contains("prk"));
    }

    #[test]
    fn no_dir_without_an_absolute_runtime_dir() {
        assert_eq!(dir(&MapEnv::new()), None);
        assert_eq!(
            dir(&MapEnv::new().with("XDG_RUNTIME_DIR", "run/user")),
            None
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn save_load_modes_and_expiry() {
        use std::os::unix::fs::PermissionsExt;
        let t = prego_auth::testing::TempDir::new("tf-cache");
        let d = t.join("prego");
        save(&d, "k1", "tok", 2_000).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode(&d), 0o700);
        assert_eq!(mode(&file(&d, "k1")), 0o600);
        assert_eq!(load(&d, "k1", 1_999).as_deref(), Some("tok"));
        assert_eq!(load(&d, "k1", 2_000), None);
        assert_eq!(load(&d, "k2", 1_000), None);
        // A file that others can read is not used.
        std::fs::set_permissions(file(&d, "k1"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load(&d, "k1", 1_000), None);
        // A new save replaces it with a private file.
        save(&d, "k1", "tok2", 3_000).unwrap();
        assert_eq!(load(&d, "k1", 1_000).as_deref(), Some("tok2"));
        // A folder that others can open is not used.
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(load(&d, "k1", 1_000), None);
        assert!(save(&d, "k1", "tok3", 3_000).is_err());
    }
}
