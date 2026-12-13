//! Secure storage for device sessions, and the refresh lock.
//!
//! A session is kept only in secure storage: the OS keychain (macOS Keychain, Windows Credential Manager,
//! Secret Service on a Linux desktop) or, on Linux without a desktop, the kernel keyring of the user session.
//! There is no plain file store.

use std::fs::File;
use std::path::{Path, PathBuf};

use crate::env::Env;
use crate::error::Error;

/// The service name of all Prego entries in the keychain.
pub const SERVICE: &str = "prego";

/// The text when no secure storage is available.
pub const NO_SECURE_STORAGE: &str = "this computer has no secure storage for a login session (no OS keychain, \
     no Secret Service and no kernel keyring). prego login never writes a session to a plain file. Use \
     PREGO_API_KEY, or a workload identity in CI";

/// Keeps text values under a key in secure storage.
pub trait SessionStore: Send + Sync {
    /// The name of the storage, for `prego status`.
    fn name(&self) -> &'static str;
    /// Returns the value of `key`, or `None` if there is none.
    fn load(&self, key: &str) -> Result<Option<String>, String>;
    /// Writes the value of `key`.
    fn save(&self, key: &str, value: &str) -> Result<(), String>;
    /// Deletes `key`. A missing key is not an error.
    fn delete(&self, key: &str) -> Result<(), String>;
}

/// Opens the secure storage of this computer.
pub fn open_store(env: &dyn Env) -> Result<Box<dyn SessionStore>, Error> {
    #[cfg(feature = "test-support")]
    if let Some(dir) = env.var("PREGO_TEST_SESSION_DIR") {
        return Ok(Box::new(test_store::DirStore(PathBuf::from(dir))));
    }
    #[cfg(feature = "session")]
    {
        keychain::open(env)
    }
    #[cfg(not(feature = "session"))]
    {
        let _ = env;
        Err(Error::Storage(NO_SECURE_STORAGE.into()))
    }
}

/// An exclusive lock around a session refresh, so that parallel processes do not use the same refresh
/// token. The lock file holds no secret. It is released when the value is dropped.
pub struct RefreshLock(#[allow(dead_code)] Option<File>);

/// Takes the refresh lock for `key` in `dir`. If no lock file can be made, the refresh goes on without a
/// lock: the STS gives the same answer to a second use of a refresh token within 10 s.
pub fn refresh_lock(dir: Option<&Path>, key: &str) -> RefreshLock {
    let Some(dir) = dir else {
        return RefreshLock(None);
    };
    if std::fs::create_dir_all(dir).is_err() {
        return RefreshLock(None);
    }
    let path = dir.join(format!("session-{:016x}.lock", fnv1a(key)));
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path)
        .ok();
    match file {
        Some(f) if f.lock().is_ok() => RefreshLock(Some(f)),
        _ => RefreshLock(None),
    }
}

/// The directory of the lock files: `$XDG_RUNTIME_DIR/prego`, `%LOCALAPPDATA%\prego` or `~/.cache/prego`.
pub fn lock_dir(env: &dyn Env) -> Option<PathBuf> {
    if let Some(d) = env.var("XDG_RUNTIME_DIR") {
        return Some(PathBuf::from(d).join("prego"));
    }
    if let Some(d) = env.var("LOCALAPPDATA") {
        return Some(PathBuf::from(d).join("prego"));
    }
    if let Some(h) = env.var("HOME") {
        return Some(PathBuf::from(h).join(".cache").join("prego"));
    }
    None
}

/// FNV-1a, 64 bit. For key names only, not for security.
pub fn fnv1a(text: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in text.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The name of the kernel keyring store.
pub const KERNEL_KEYRING: &str = "kernel keyring (lost at reboot)";

/// The file that records which store holds each entry: `prego/session-stores.json` in the settings
/// directory, mode 0600. It holds only store names and FNV-1a hashes of the storage key NAMES
/// (`session:<tenant>@<STS URL>` and `token:<tenant>@<STS URL>#<hash of the registry base URL>`). No value
/// in it is derived from a token or another secret.
pub fn marker_path(env: &dyn Env) -> Option<PathBuf> {
    crate::FileConfig::path(env).and_then(|p| p.parent().map(|d| d.join("session-stores.json")))
}

/// Writes a new file with mode 0600 (owner only) on Unix.
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)
}

/// Several stores in order (Linux: Secret Service, then the kernel keyring). A value is written to the first
/// store that accepts it. The marker file records that store, and reads use only that store, so an old
/// value in another store is never read. A delete goes to all stores.
pub struct Chain {
    stores: Vec<Box<dyn SessionStore>>,
    marker: Option<PathBuf>,
    used: std::sync::Mutex<Option<&'static str>>,
}

impl Chain {
    /// A chain of `stores`, with the marker file at `marker`.
    pub fn new(stores: Vec<Box<dyn SessionStore>>, marker: Option<PathBuf>) -> Self {
        Chain {
            stores,
            marker,
            used: std::sync::Mutex::new(None),
        }
    }

    fn marks(&self) -> std::collections::BTreeMap<String, String> {
        self.marker
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn set_mark(&self, key: &str, store: Option<&str>) {
        let Some(path) = &self.marker else { return };
        let mut marks = self.marks();
        let id = format!("{:016x}", fnv1a(key));
        match store {
            Some(s) => marks.insert(id, s.to_string()),
            None => marks.remove(&id),
        };
        if let Some(dir) = path.parent() {
            let _ = std::fs::create_dir_all(dir);
        }
        let tmp = path.with_extension("json.tmp");
        if let Ok(text) = serde_json::to_string(&marks) {
            if write_private(&tmp, text.as_bytes()).is_ok() {
                let _ = std::fs::rename(&tmp, path);
            }
        }
    }

    fn marked(&self, key: &str) -> Option<&dyn SessionStore> {
        let name = self.marks().remove(&format!("{:016x}", fnv1a(key)))?;
        self.stores
            .iter()
            .find(|s| s.name() == name)
            .map(|s| s.as_ref())
    }

    fn note(&self, name: &'static str) {
        if let Ok(mut u) = self.used.lock() {
            *u = Some(name);
        }
    }
}

impl SessionStore for Chain {
    fn name(&self) -> &'static str {
        self.used
            .lock()
            .ok()
            .and_then(|u| *u)
            .or_else(|| self.stores.first().map(|s| s.name()))
            .unwrap_or("none")
    }

    fn load(&self, key: &str) -> Result<Option<String>, String> {
        if let Some(store) = self.marked(key) {
            self.note(store.name());
            return store.load(key);
        }
        // No marker (for example, the settings directory was deleted): the first store that has the key.
        for store in &self.stores {
            if let Some(v) = store.load(key)? {
                self.note(store.name());
                return Ok(Some(v));
            }
        }
        Ok(None)
    }

    fn save(&self, key: &str, value: &str) -> Result<(), String> {
        let mut errors = Vec::new();
        for (i, store) in self.stores.iter().enumerate() {
            match store.save(key, value) {
                Ok(()) => {
                    self.set_mark(key, Some(store.name()));
                    self.note(store.name());
                    for (j, other) in self.stores.iter().enumerate() {
                        if j != i {
                            let _ = other.delete(key);
                        }
                    }
                    return Ok(());
                }
                Err(e) => errors.push(format!("{}: {e}", store.name())),
            }
        }
        Err(errors.join("; "))
    }

    fn delete(&self, key: &str) -> Result<(), String> {
        let mut result = Ok(());
        for store in &self.stores {
            if let Err(e) = store.delete(key) {
                result = Err(e);
            }
        }
        self.set_mark(key, None);
        result
    }
}

/// Values in memory. For tests.
#[cfg(any(test, feature = "test-support"))]
#[derive(Default)]
pub struct MemStore(pub std::sync::Mutex<std::collections::HashMap<String, String>>);

#[cfg(any(test, feature = "test-support"))]
impl SessionStore for MemStore {
    fn name(&self) -> &'static str {
        "memory"
    }
    fn load(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.0.lock().unwrap().get(key).cloned())
    }
    fn save(&self, key: &str, value: &str) -> Result<(), String> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_string(), value.to_string());
        Ok(())
    }
    fn delete(&self, key: &str) -> Result<(), String> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
}

/// A directory store, for the integration tests of the binaries only (`PREGO_TEST_SESSION_DIR`). It is not
/// in a release build: the `test-support` feature is only on for tests.
#[cfg(feature = "test-support")]
mod test_store {
    use super::{fnv1a, SessionStore};
    use std::path::PathBuf;

    pub struct DirStore(pub PathBuf);

    impl DirStore {
        fn path(&self, key: &str) -> PathBuf {
            self.0.join(format!("{:016x}.json", fnv1a(key)))
        }
    }

    impl SessionStore for DirStore {
        fn name(&self) -> &'static str {
            "test directory"
        }
        fn load(&self, key: &str) -> Result<Option<String>, String> {
            match std::fs::read_to_string(self.path(key)) {
                Ok(s) => Ok(Some(s)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }
        fn save(&self, key: &str, value: &str) -> Result<(), String> {
            std::fs::create_dir_all(&self.0).map_err(|e| e.to_string())?;
            std::fs::write(self.path(key), value).map_err(|e| e.to_string())
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            match std::fs::remove_file(self.path(key)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            }
        }
    }
}

#[cfg(feature = "session")]
mod keychain {
    #[cfg(target_os = "linux")]
    use super::KERNEL_KEYRING;
    use super::{SessionStore, NO_SECURE_STORAGE, SERVICE};
    use crate::env::Env;
    use crate::error::Error;
    use keyring_core::{CredentialStore, Entry};
    use std::sync::Arc;

    // keyring 4 (keyring-core and the store crates). The entry names are the same as with keyring 3.6, so a
    // session that keyring 3 wrote is still found:
    // - macOS Keychain: a generic password, service `prego`, account = the key.
    // - Windows Credential Manager: a generic credential, target `<key>.prego`, the value in UTF-16.
    // - Secret Service: see `secret_service_store` (not a keyring crate).
    // - Kernel keyring: a user key `keyring-rs:<key>@prego` in the session keyring. The store crate's default
    //   prefix is `keyring:`, so the prefix is set here.

    #[derive(Clone, Copy)]
    enum Backend {
        /// The platform default: macOS Keychain or Windows Credential Manager.
        #[cfg_attr(target_os = "linux", allow(dead_code))]
        Native,
        #[cfg(target_os = "linux")]
        Kernel,
    }

    pub struct Keychain {
        backend: Backend,
        store: Arc<CredentialStore>,
    }

    /// Makes the store of `backend`. An error if this computer does not have it.
    fn store(backend: Backend) -> keyring_core::Result<Arc<CredentialStore>> {
        match backend {
            #[cfg(target_os = "macos")]
            Backend::Native => Ok(apple_native_keyring_store::keychain::Store::new()?),
            #[cfg(windows)]
            Backend::Native => Ok(windows_native_keyring_store::Store::new()?),
            #[cfg(not(any(target_os = "macos", windows)))]
            Backend::Native => Err(keyring_core::Error::NoDefaultStore),
            #[cfg(target_os = "linux")]
            Backend::Kernel => Ok(linux_keyutils_keyring_store::Store::new_with_configuration(
                &std::collections::HashMap::from([("prefix", "keyring-rs:")]),
            )?),
        }
    }

    impl Keychain {
        /// The store of `backend`, if a read of a probe key works (a missing key is a working store).
        fn open(backend: Backend) -> Option<Self> {
            let k = Keychain {
                backend,
                store: store(backend).ok()?,
            };
            match k.entry("probe").and_then(|e| e.get_password()) {
                Ok(_) | Err(keyring_core::Error::NoEntry) => Some(k),
                Err(_) => None,
            }
        }

        fn entry(&self, key: &str) -> keyring_core::Result<Entry> {
            Entry::new_in_store(&self.store, SERVICE, key)
        }
    }

    pub fn open(env: &dyn Env) -> Result<Box<dyn SessionStore>, Error> {
        #[cfg(target_os = "linux")]
        {
            // The Secret Service first (a desktop), then the kernel keyring. A Secret Service can answer
            // reads but refuse writes (a locked collection with no unlock prompt): then the kernel keyring
            // takes the session.
            let mut backends: Vec<Box<dyn SessionStore>> = Vec::new();
            if env.var("DBUS_SESSION_BUS_ADDRESS").is_some() {
                if let Some(s) = super::secret_service_store::SecretServiceStore::open() {
                    backends.push(Box::new(s));
                }
            }
            if let Some(k) = Keychain::open(Backend::Kernel) {
                backends.push(Box::new(k));
            }
            if backends.is_empty() {
                return Err(Error::Storage(NO_SECURE_STORAGE.into()));
            }
            Ok(Box::new(super::Chain::new(
                backends,
                super::marker_path(env),
            )))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = env;
            match Keychain::open(Backend::Native) {
                Some(k) => Ok(Box::new(k)),
                None => Err(Error::Storage(NO_SECURE_STORAGE.into())),
            }
        }
    }

    impl SessionStore for Keychain {
        fn name(&self) -> &'static str {
            match self.backend {
                #[cfg(target_os = "macos")]
                Backend::Native => "macOS Keychain",
                #[cfg(windows)]
                Backend::Native => "Windows Credential Manager",
                #[cfg(not(any(target_os = "macos", windows)))]
                Backend::Native => "OS keychain",
                #[cfg(target_os = "linux")]
                Backend::Kernel => KERNEL_KEYRING,
            }
        }
        fn load(&self, key: &str) -> Result<Option<String>, String> {
            match self.entry(key).and_then(|e| e.get_password()) {
                Ok(v) => Ok(Some(v)),
                Err(keyring_core::Error::NoEntry) => Ok(None),
                Err(e) => Err(e.to_string()),
            }
        }
        fn save(&self, key: &str, value: &str) -> Result<(), String> {
            self.entry(key)
                .and_then(|e| e.set_password(value))
                .map_err(|e| e.to_string())
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            match self.entry(key).and_then(|e| e.delete_credential()) {
                Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
    }

    /// Runs on the Windows CI job: a real Windows Credential Manager entry.
    #[cfg(all(test, windows))]
    mod windows_tests {
        use super::*;

        #[test]
        fn credential_manager_round_trip() {
            let store = Keychain::open(Backend::Native).expect("Credential Manager");
            assert_eq!(store.name(), "Windows Credential Manager");
            let key = format!("ci-test:{}", std::process::id());
            let value = "x".repeat(1280);
            store.save(&key, &value).unwrap();
            assert_eq!(store.load(&key).unwrap().as_deref(), Some(value.as_str()));
            // Credential Manager keeps at most 2560 bytes, and keyring writes UTF-16: 1280 characters.
            let e = store.save(&key, &"x".repeat(1281)).unwrap_err();
            assert!(e.contains("UTF-16"), "{e}");
            store.delete(&key).unwrap();
            assert_eq!(store.load(&key).unwrap(), None);
        }
    }
}

/// The Secret Service store (a Linux desktop: GNOME Keyring, KWallet), on secret-service 6.
///
/// An entry is an item with the attributes `service` = `prego` and `username` = the key, as keyring 3.6 and the
/// keyring 4 store crate make them. The search uses only these two attributes, in all collections, so it also
/// finds the items of earlier releases (they have `target` = `default` too). A write updates the matching item,
/// or makes a new item in the default collection. Locked items and collections are unlocked first (the desktop
/// can show an unlock prompt).
#[cfg(all(feature = "session", target_os = "linux"))]
mod secret_service_store {
    use super::{SessionStore, SERVICE};
    use secret_service::blocking::{Item, SecretService};
    use secret_service::EncryptionType;
    use std::collections::HashMap;
    use std::sync::Mutex;

    pub struct SecretServiceStore(Mutex<SecretService<'static>>);

    fn fail(e: secret_service::Error) -> String {
        format!("Secret Service: {e}")
    }

    fn attributes(key: &str) -> HashMap<&str, &str> {
        HashMap::from([("service", SERVICE), ("username", key)])
    }

    impl SecretServiceStore {
        /// Connects to the Secret Service, if a read of a probe key works (a missing key is a working store).
        pub fn open() -> Option<Self> {
            let store =
                SecretServiceStore(Mutex::new(SecretService::connect(EncryptionType::Dh).ok()?));
            store.load("probe").ok().map(|_| store)
        }

        /// Runs `f` with the unlocked items of `key`.
        fn with_items<T>(
            &self,
            key: &str,
            f: impl FnOnce(&SecretService<'static>, Vec<&Item<'_>>) -> Result<T, String>,
        ) -> Result<T, String> {
            let ss = self
                .0
                .lock()
                .map_err(|_| "Secret Service: lock poisoned".to_string())?;
            let found = ss.search_items(attributes(key)).map_err(fail)?;
            if !found.locked.is_empty() {
                let locked: Vec<&Item<'_>> = found.locked.iter().collect();
                ss.unlock_all(&locked).map_err(fail)?;
            }
            let items = found.unlocked.iter().chain(found.locked.iter()).collect();
            f(&ss, items)
        }
    }

    fn ambiguous(n: usize) -> String {
        format!(
            "Secret Service: {n} items match service `{SERVICE}` and this key. Delete the copies (prego logout), \
             then log in again"
        )
    }

    impl SessionStore for SecretServiceStore {
        fn name(&self) -> &'static str {
            "Secret Service"
        }

        fn load(&self, key: &str) -> Result<Option<String>, String> {
            self.with_items(key, |_, items| match items.as_slice() {
                [] => Ok(None),
                [item] => {
                    let secret = item.get_secret().map_err(fail)?;
                    String::from_utf8(secret)
                        .map(Some)
                        .map_err(|_| "Secret Service: the value is not UTF-8".to_string())
                }
                more => Err(ambiguous(more.len())),
            })
        }

        fn save(&self, key: &str, value: &str) -> Result<(), String> {
            self.with_items(key, |ss, items| match items.as_slice() {
                [] => {
                    let collection = ss.get_default_collection().map_err(fail)?;
                    collection.ensure_unlocked().map_err(fail)?;
                    collection
                        .create_item(
                            &format!("{key}@{SERVICE}"),
                            attributes(key),
                            value.as_bytes(),
                            true,
                            "text/plain",
                        )
                        .map(|_| ())
                        .map_err(fail)
                }
                [item] => item
                    .set_secret(value.as_bytes(), "text/plain")
                    .map_err(fail),
                more => Err(ambiguous(more.len())),
            })
        }

        /// Deletes all matching items, so that a logout also removes copies.
        fn delete(&self, key: &str) -> Result<(), String> {
            self.with_items(key, |_, items| {
                for item in items {
                    item.delete().map_err(fail)?;
                }
                Ok(())
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// A store like a locked Secret Service: reads work, writes can be refused.
    struct Lockable {
        name: &'static str,
        values: Arc<MemStore>,
        locked: Arc<AtomicBool>,
    }

    impl SessionStore for Lockable {
        fn name(&self) -> &'static str {
            self.name
        }
        fn load(&self, key: &str) -> Result<Option<String>, String> {
            self.values.load(key)
        }
        fn save(&self, key: &str, value: &str) -> Result<(), String> {
            if self.locked.load(Ordering::SeqCst) {
                return Err("locked collection".into());
            }
            self.values.save(key, value)
        }
        fn delete(&self, key: &str) -> Result<(), String> {
            if self.locked.load(Ordering::SeqCst) {
                return Err("locked collection".into());
            }
            self.values.delete(key)
        }
    }

    #[allow(clippy::type_complexity)]
    fn chain(
        dir: &str,
    ) -> (
        Chain,
        Arc<MemStore>,
        Arc<MemStore>,
        Arc<AtomicBool>,
        crate::testing::TempDir,
    ) {
        let ss = Arc::new(MemStore::default());
        let kernel = Arc::new(MemStore::default());
        let locked = Arc::new(AtomicBool::new(false));
        let tmp = crate::testing::TempDir::new(&format!("prego-marker-{dir}"));
        let marker = tmp.join("session-stores.json");
        let c = Chain::new(
            vec![
                Box::new(Lockable {
                    name: "secret service",
                    values: ss.clone(),
                    locked: locked.clone(),
                }),
                Box::new(Lockable {
                    name: "kernel",
                    values: kernel.clone(),
                    locked: Arc::new(AtomicBool::new(false)),
                }),
            ],
            Some(marker),
        );
        (c, ss, kernel, locked, tmp)
    }

    #[test]
    fn a_refused_write_goes_to_the_next_store_and_the_old_value_is_never_read() {
        let (c, ss, kernel, locked, _tmp) = chain("refused");
        c.save("k", "rt-1").unwrap();
        assert_eq!(c.name(), "secret service");
        // The marker holds the store name and a hash of the key name, never the value.
        let marker = c.marker.clone().unwrap();
        let text = std::fs::read_to_string(&marker).unwrap();
        assert_eq!(
            text,
            format!(r#"{{"{:016x}":"secret service"}}"#, fnv1a("k"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&marker).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(ss.load("k").unwrap().as_deref(), Some("rt-1"));

        // The Secret Service is locked now: reads work, writes do not. The new value goes to the kernel
        // keyring, and the stale "rt-1" in the Secret Service is not read again.
        locked.store(true, Ordering::SeqCst);
        c.save("k", "rt-2").unwrap();
        assert_eq!(kernel.load("k").unwrap().as_deref(), Some("rt-2"));
        assert_eq!(ss.load("k").unwrap().as_deref(), Some("rt-1"));
        assert_eq!(c.load("k").unwrap().as_deref(), Some("rt-2"));
        assert_eq!(c.name(), "kernel");

        // Unlocked again: the next write goes to the Secret Service, and the kernel copy is deleted.
        locked.store(false, Ordering::SeqCst);
        c.save("k", "rt-3").unwrap();
        assert_eq!(c.load("k").unwrap().as_deref(), Some("rt-3"));
        assert_eq!(kernel.load("k").unwrap(), None);

        // A delete goes to all stores and removes the mark.
        c.delete("k").unwrap();
        assert_eq!(c.load("k").unwrap(), None);
    }

    #[test]
    fn all_stores_refuse() {
        let ss = Arc::new(MemStore::default());
        let locked = Arc::new(AtomicBool::new(true));
        let c = Chain::new(
            vec![Box::new(Lockable {
                name: "secret service",
                values: ss,
                locked,
            })],
            None,
        );
        let e = c.save("k", "v").unwrap_err();
        assert!(e.contains("secret service: locked collection"), "{e}");
    }

    /// A write, read and delete in the real secure storage of this computer. Not in CI: run it by hand with
    /// `cargo test -p prego-auth -- --ignored real_store`.
    #[test]
    #[ignore]
    #[cfg(feature = "session")]
    fn real_store_round_trip() {
        let store = open_store(&crate::ProcessEnv).expect("secure storage");
        let key = format!("test:round-trip-{}", std::process::id());
        store.save(&key, "value-1").unwrap();
        assert_eq!(store.load(&key).unwrap().as_deref(), Some("value-1"));
        store.save(&key, "value-2").unwrap();
        assert_eq!(store.load(&key).unwrap().as_deref(), Some("value-2"));
        store.delete(&key).unwrap();
        assert_eq!(store.load(&key).unwrap(), None);
        store.delete(&key).unwrap();
        eprintln!("store: {}", store.name());
    }
}
