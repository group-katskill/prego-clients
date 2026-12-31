//! `prego tf publish` and `prego tf token`: OpenTofu and Terraform modules (ADR-0076).
//!
//! A module address has three parts, `<host>/<namespace>/<name>/<system>`. The Prego tenant and namespace share the
//! first part as `<tenant>_<namespace>`: a tenant or namespace slug has no `_`, so the split is exact.

pub mod archive;

use std::path::Path;

use prego_auth::http::Body;
use prego_auth::{Config, Env};
use serde_json::{json, Value};

use crate::env::text;
use crate::snippet::{api_error, seg, Api};

/// The production module host.
pub const TF_HOST: &str = "tf.prego.k8skill.com";
/// The most characters in the first address part, `<tenant>_<namespace>`: the limit of the Terraform and OpenTofu
/// address parsers.
pub const MAX_NAMESPACE_PART: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TfCommand {
    Publish {
        dir: String,
        version: String,
        namespace: Option<String>,
        name: Option<String>,
        system: Option<String>,
        host: Option<String>,
        /// Also (or, with `dry_run`, only) write the archive to this new file.
        out: Option<String>,
        dry_run: bool,
    },
    Token {
        host: Option<String>,
    },
}

/// A tenant or namespace slug in a module address: `^[a-z][a-z0-9-]{1,38}[a-z0-9]$` (ADR-0076 item 4).
pub fn check_slug(what: &str, s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let ok = (3..=40).contains(&b.len())
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b[b.len() - 1] != b'-';
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad {what} `{s}` for a module address: 3 to 40 characters from a-z, 0-9 and `-`, starting with a \
             letter and not ending with `-`"
        ))
    }
}

fn alnum(c: &u8) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit()
}

/// A module name: `^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$`, the rule of the Terraform and OpenTofu parsers.
pub fn check_name(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    let ok = (1..=64).contains(&b.len())
        && alnum(&b[0])
        && alnum(&b[b.len() - 1])
        && b.iter().all(|c| alnum(c) || *c == b'-');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad module name `{s}`: 1 to 64 characters from a-z, 0-9 and `-`, not starting or ending with `-`"
        ))
    }
}

/// A target system: `^[a-z0-9]{1,64}$`. The tools refuse `-` and `_` in it.
pub fn check_system(s: &str) -> Result<(), String> {
    let b = s.as_bytes();
    if (1..=64).contains(&b.len()) && b.iter().all(alnum) {
        Ok(())
    } else {
        Err(format!(
            "bad module system `{s}`: 1 to 64 characters from a-z and 0-9 only (no `-` or `_`), for example aws"
        ))
    }
}

/// `<tenant>_<namespace>` has at most [`MAX_NAMESPACE_PART`] characters.
pub fn check_namespace_part(tenant: &str, namespace: &str) -> Result<(), String> {
    let n = tenant.len() + 1 + namespace.len();
    if n <= MAX_NAMESPACE_PART {
        Ok(())
    } else {
        Err(format!(
            "the address part `{tenant}_{namespace}` has {n} characters; the module tools allow at most \
             {MAX_NAMESPACE_PART}. Use a shorter namespace"
        ))
    }
}

/// A module version: SemVer 2.0 with no leading `v` and no build metadata (`+...`), which the module protocol
/// does not keep apart.
pub fn check_version(v: &str) -> Result<(), String> {
    let bad = || {
        format!(
            "bad version `{v}`: a module version is SemVer with no leading v and no +build part, for example \
             1.4.0 or 2.0.0-rc.1"
        )
    };
    if v.contains('+') {
        return Err(bad());
    }
    crate::apispec::check_label(v).map_err(|_| bad())
}

/// The name and system from a folder name `terraform-<system>-<name>` or `tofu-<system>-<name>` (the usual
/// repository name of a module).
pub fn from_folder_name(folder: &str) -> Option<(String, String)> {
    let rest = folder
        .strip_prefix("terraform-")
        .or_else(|| folder.strip_prefix("tofu-"))?;
    let (system, name) = rest.split_once('-')?;
    (check_system(system).is_ok() && check_name(name).is_ok())
        .then(|| (name.to_string(), system.to_string()))
}

/// The `source` value of a module block.
pub fn source_line(host: &str, tenant: &str, namespace: &str, name: &str, system: &str) -> String {
    format!("{host}/{tenant}_{namespace}/{name}/{system}")
}

/// The environment variable that holds the token for `host` in both tools: `TF_TOKEN_` and the host with `.`
/// as `_` and `-` as `__`.
pub fn token_var(host: &str) -> String {
    format!("TF_TOKEN_{}", host.replace('-', "__").replace('.', "_"))
}

/// `--host`, then `PREGO_TF_HOST`, then the production host.
fn host_of(host: Option<&str>, env: &dyn Env) -> Result<String, String> {
    let h = host
        .map(str::to_string)
        .or_else(|| env.var("PREGO_TF_HOST"))
        .unwrap_or_else(|| TF_HOST.to_string());
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.' || b == b':'
        });
    if ok {
        Ok(h)
    } else {
        Err(format!(
            "prego: bad module host `{h}`: a host name such as {TF_HOST}"
        ))
    }
}

/// The STS `resource` of a module token: the whole host (QB #129). The registry checks the grants on each request,
/// so one token reads the modules of every namespace and tenant that the caller has grants for.
pub fn resource(host: &str) -> String {
    format!("https://{host}/")
}

pub fn run(globals: &[&str], c: &TfCommand, env: &dyn Env) -> Result<(), String> {
    match c {
        TfCommand::Token { host } => {
            let host = host_of(host.as_deref(), env)?;
            let config = Config::from_args(globals, env).map_err(|e| e.to_string())?;
            let (_, token) =
                crate::token::registry_token(&config, &[], Some(&resource(&host)), env)?;
            println!("{}", token.token.expose());
            eprintln!(
                "prego: a token for {host}, valid for {}. Put it in {}.",
                crate::token::minutes(token.lifetime),
                token_var(&host)
            );
            Ok(())
        }
        TfCommand::Publish {
            dir,
            version,
            namespace,
            name,
            system,
            host,
            out,
            dry_run,
        } => {
            check_version(version)?;
            let host = host_of(host.as_deref(), env)?;
            let (name, system) = match (name, system) {
                (Some(n), Some(s)) => (n.clone(), s.clone()),
                (None, None) => {
                    let folder = Path::new(dir)
                        .canonicalize()
                        .ok()
                        .and_then(|p| p.file_name().map(|f| f.to_string_lossy().into_owned()))
                        .unwrap_or_default();
                    from_folder_name(&folder).ok_or_else(|| {
                        format!(
                            "prego tf publish: give --name and --system (the folder name `{folder}` is not \
                             terraform-<system>-<name>)"
                        )
                    })?
                }
                _ => return Err("prego tf publish: give --name and --system together".into()),
            };
            check_name(&name)?;
            check_system(&system)?;
            let namespace = namespace.clone().unwrap_or_else(|| "default".into());
            check_slug("namespace", &namespace)?;
            let config = Config::from_args(globals, env).map_err(|e| e.to_string())?;
            check_slug("tenant", &config.tenant)?;
            check_namespace_part(&config.tenant, &namespace)?;

            let a = archive::pack(Path::new(dir)).map_err(|e| format!("prego tf publish: {e}"))?;
            for s in &a.skipped {
                eprintln!("  left out: {s}");
            }
            for v in &a.var_files {
                eprintln!(
                    "  note: {v} is in the archive. Variable files can hold secrets; check it, or move it out"
                );
            }
            eprintln!(
                "{} files, {} bytes, sha256 {}",
                a.files.len(),
                a.bytes.len(),
                a.sha256
            );
            if let Some(o) = out {
                archive::write_new(Path::new(o), &a.bytes)
                    .map_err(|e| format!("prego tf publish: {e}"))?;
                eprintln!("archive written to {o}");
            }
            let mut source = source_line(&host, &config.tenant, &namespace, &name, &system);
            if *dry_run {
                eprintln!("dry run: nothing was sent. The source would be:");
                println!("{source}");
                return Ok(());
            }
            let api = Api::with_prefix(globals, &config.tenant, env, "tfmodule")?;
            let m = ModuleRef {
                tenant: config.tenant.clone(),
                namespace,
                name,
                system,
            };
            let done = publish(&api, &m, version, &a)?;
            // `attestation_id` (a string, or null when signing is off), as for builds (api.md 16.3). An
            // `attestation` string or object with `id` is read too, as a fallback.
            let attestation = match (&done["attestation_id"], &done["attestation"]) {
                (Value::String(id), _) | (_, Value::String(id)) => id.clone(),
                (_, Value::Object(o)) => o.get("id").map(text).unwrap_or_default(),
                _ => String::new(),
            };
            eprintln!(
                "{}/{} {version}: published{}",
                m.long(),
                m.system,
                if attestation.is_empty() {
                    String::new()
                } else {
                    format!(", attestation {attestation}")
                }
            );
            // Prego gives the source of the version; with --host set to a test host it can differ from ours.
            if let Some(s) = done["source"].as_str().filter(|s| !s.is_empty()) {
                if s != source {
                    eprintln!("note: Prego gives the source as {s}");
                }
                source = s.to_string();
            }
            eprintln!("Use it as:");
            eprintln!("  module \"{}\" {{", m.name);
            eprintln!("    source  = \"{source}\"");
            eprintln!("    version = \"{version}\"");
            eprintln!("  }}");
            println!("{source}");
            Ok(())
        }
    }
}

pub struct ModuleRef {
    pub tenant: String,
    pub namespace: String,
    pub name: String,
    pub system: String,
}

impl ModuleRef {
    fn base(&self) -> String {
        format!(
            "{}/{}/{}/{}",
            seg(&self.tenant),
            seg(&self.namespace),
            seg(&self.name),
            seg(&self.system)
        )
    }

    fn long(&self) -> String {
        format!("{}/{}/{}", self.tenant, self.namespace, self.name)
    }
}

/// The upload of one archive in an upload session (the shape of api.md 16.2, tfmodule wire of registry 1.46.0):
/// open with the version, size and sha256; parts 1, 2, ...; commit with an empty body; a cancel when a step fails.
fn publish(api: &Api, m: &ModuleRef, version: &str, a: &archive::Archive) -> Result<Value, String> {
    let what = format!("publish {}/{} {version}", m.long(), m.system);
    let body = json!({
        "version": version,
        "size": a.bytes.len(),
        "sha256": a.sha256,
    });
    let text_body = body.to_string();
    let res = api.send(
        "POST",
        &format!("{}/uploads", m.base()),
        Some("application/json"),
        Body::Bytes(text_body.as_bytes()),
    )?;
    if res.status == 409 {
        return Err(exists(&what, version));
    }
    if res.status == 413 {
        return Err(format!(
            "prego: {what}: the archive is too large for Prego ({} bytes)",
            a.bytes.len()
        ));
    }
    if !(200..300).contains(&res.status) {
        return Err(api_error(&res, &what));
    }
    let open: Value = serde_json::from_str(&res.body)
        .map_err(|e| format!("prego: {what}: the answer is not JSON: {e}"))?;
    let id = open["upload_id"]
        .as_str()
        .ok_or_else(|| format!("prego: {what}: the answer has no upload_id"))?
        .to_string();
    let max = open["part_size_max"]
        .as_u64()
        .unwrap_or(crate::build::MAX_PART)
        .clamp(1, crate::build::MAX_PART);
    let result = send_parts(api, m, &id, &a.bytes, max)
        .map_err(|e| (e, false))
        .and_then(|()| commit(api, m, &id, &what, version).map_err(|e| (e, true)));
    match result {
        Ok(v) => Ok(v),
        Err((e, committed)) => {
            let _ = api.send(
                "DELETE",
                &format!("{}/uploads/{}", m.base(), seg(&id)),
                None,
                Body::Empty,
            );
            if committed {
                Err(format!(
                    "{e} The upload was cancelled. If the commit reached Prego before the error, the version can \
                     be there: check it before you publish again."
                ))
            } else {
                Err(format!("{e} The upload was cancelled; nothing was stored."))
            }
        }
    }
}

fn exists(what: &str, version: &str) -> String {
    format!("prego: {what}: version {version} exists. A module version does not change; publish a new version")
}

/// `POST .../commit` with an empty body; the answer is the new version.
fn commit(api: &Api, m: &ModuleRef, id: &str, what: &str, version: &str) -> Result<Value, String> {
    let res = api.send(
        "POST",
        &format!("{}/uploads/{}/commit", m.base(), seg(id)),
        None,
        Body::Empty,
    )?;
    if res.status == 409 {
        return Err(exists(what, version));
    }
    if res.status == 400 {
        let v: Value = serde_json::from_str(&res.body).unwrap_or(Value::Null);
        if v["error"]["code"] == "invalid_archive" {
            return Err(format!(
                "prego: commit {what}: Prego refused the archive (invalid_archive): {}",
                text(&v["error"]["message"])
            ));
        }
    }
    if !(200..300).contains(&res.status) {
        return Err(api_error(&res, &format!("commit {what}")));
    }
    serde_json::from_str(&res.body)
        .map_err(|e| format!("prego: commit {what}: the answer is not JSON: {e}"))
}

fn send_parts(api: &Api, m: &ModuleRef, id: &str, bytes: &[u8], part: u64) -> Result<(), String> {
    for (n, (offset, len)) in crate::build::parts(bytes.len() as u64, part)
        .into_iter()
        .enumerate()
    {
        if len == 0 {
            continue;
        }
        let chunk = &bytes[offset as usize..(offset + len) as usize];
        let path = format!("{}/uploads/{}/parts/{}", m.base(), seg(id), n + 1);
        let res = api.send(
            "PUT",
            &path,
            Some("application/octet-stream"),
            Body::Bytes(chunk),
        )?;
        if !(200..300).contains(&res.status) {
            let v: Value = serde_json::from_str(&res.body).unwrap_or(Value::Null);
            if res.status == 422 && v["error"]["code"] == "digest_mismatch" {
                return Err(
                    "prego: the bytes that Prego received do not have the sha256 of the archive"
                        .into(),
                );
            }
            return Err(api_error(&res, &format!("archive part {}", n + 1)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_parts_and_versions() {
        for ok in ["acme", "group-katskill", "a-b--c", "abc"] {
            assert!(check_slug("tenant", ok).is_ok(), "{ok}");
        }
        for bad in [
            "ab",
            "acme_x",
            "-acme",
            "acme-",
            "Acme",
            "1acme",
            &"a".repeat(41),
        ] {
            assert!(check_slug("tenant", bad).is_err(), "{bad}");
        }
        for ok in ["bastion", "aws", "0x", "a", "vpc-peering", &"a".repeat(64)] {
            assert!(check_name(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-a", "a-", "a_b", "A", &"a".repeat(65)] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        for ok in ["aws", "azurerm", "k8s", &"a".repeat(64)] {
            assert!(check_system(ok).is_ok(), "{ok}");
        }
        for bad in ["", "my-cloud", "a_b", "AWS", &"a".repeat(65)] {
            assert!(check_system(bad).is_err(), "{bad}");
        }
        assert!(check_namespace_part("acme", &"n".repeat(59)).is_ok());
        assert!(check_namespace_part("acme", &"n".repeat(60)).is_err());
        for ok in ["1.0.0", "0.1.2", "2.0.0-rc.1"] {
            assert!(check_version(ok).is_ok(), "{ok}");
        }
        for bad in ["v1.0.0", "1.0", "1.0.0+b1", "01.0.0", ""] {
            assert!(check_version(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn folder_names_source_and_token_var() {
        assert_eq!(
            from_folder_name("terraform-aws-bastion"),
            Some(("bastion".into(), "aws".into()))
        );
        assert_eq!(
            from_folder_name("tofu-google-vpc-peering"),
            Some(("vpc-peering".into(), "google".into()))
        );
        assert_eq!(from_folder_name("bastion"), None);
        assert_eq!(from_folder_name("terraform-aws"), None);
        assert_eq!(
            source_line(TF_HOST, "acme", "infra", "bastion", "aws"),
            "tf.prego.k8skill.com/acme_infra/bastion/aws"
        );
        assert_eq!(token_var(TF_HOST), "TF_TOKEN_tf_prego_k8skill_com");
        assert_eq!(
            token_var("tf-staging.prego.k8skill.com"),
            "TF_TOKEN_tf__staging_prego_k8skill_com"
        );
        assert_eq!(resource(TF_HOST), "https://tf.prego.k8skill.com/");
    }

    #[test]
    fn host_choice() {
        let env = prego_auth::MapEnv::new();
        assert_eq!(host_of(None, &env).unwrap(), TF_HOST);
        let env = prego_auth::MapEnv::new().with("PREGO_TF_HOST", "tf-staging.prego.k8skill.com");
        assert_eq!(host_of(None, &env).unwrap(), "tf-staging.prego.k8skill.com");
        assert_eq!(
            host_of(Some("127.0.0.1:8080"), &env).unwrap(),
            "127.0.0.1:8080"
        );
        assert!(host_of(Some("https://x"), &env).is_err());
    }
}
