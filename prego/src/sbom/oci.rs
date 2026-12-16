//! `prego sbom push <file> --oci <image>` (api.md section 17.7): writes the SBOM as an OCI referrer of the image,
//! with the OCI Distribution API. The registry then indexes it as an SBOM version: namespace and name from the
//! repository, version `oci-<first 16 hex of the referrer manifest digest>`, subject `sha256:<image digest>`.
//!
//! The referrer manifest has no time in it, so a push of the same SBOM to the same image gives the same digest
//! again and changes nothing.

use std::io::Write as _;
use std::time::Duration;

use prego_auth::http::Http;
use prego_auth::oci::oci_hosts;
use prego_auth::sources::find_subject_token;
use prego_auth::{Config, Env, FileConfig};
use serde_json::{json, Value};

use super::{check_name, detect, hex_sha256, read_document, Detected};
use crate::env::text;
use crate::oci::input::{Blob, Manifest, Source, MAX_MANIFEST_BYTES, OCI_MANIFEST};
use crate::oci::reference::Reference;
use crate::oci::registry::{BlobResult, Registry};
use crate::snippet::{api_error, parse_json, seg, Api};

/// The empty config of an artifact manifest (OCI image spec 1.1): the 2 bytes `{}`.
pub const EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";
const EMPTY_BYTES: &[u8] = b"{}";
/// Waits before each read of the indexed SBOM. The registry indexes it just after the manifest push.
const INDEX_WAITS: [u64; 5] = [0, 1, 2, 3, 4];

/// The media type of an SBOM referrer (api.md 17.7).
pub fn media_type(d: &Detected) -> &'static str {
    match d.format {
        "spdx" => "application/spdx+json",
        _ => "application/vnd.cyclonedx+json",
    }
}

/// An image to attach an SBOM to: `[host/]<tenant>/<namespace>/<repo>:<tag>` or `...@sha256:<hex>`. Gives the
/// reference and the tag or digest to read.
pub fn parse_image(s: &str) -> Result<(Reference, String), String> {
    let bad = |why: &str| format!("bad image `{s}` for --oci: {why}");
    let (name, digest) = match s.split_once('@') {
        Some((n, d)) => (n, Some(d)),
        None => (s, None),
    };
    if let Some(d) = digest {
        let ok = d.strip_prefix("sha256:").is_some_and(|h| {
            h.len() == 64
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        });
        if !ok {
            return Err(bad("the digest must be sha256:<64 lowercase hex>"));
        }
    }
    let last = name.rsplit('/').next().unwrap_or("");
    if digest.is_none() && !last.contains(':') {
        return Err(bad(
            "give the image with a tag or a digest: <image>:<tag> or <image>@sha256:<hex>",
        ));
    }
    let r = Reference::parse(name).map_err(|e| format!("prego: {e}"))?;
    let at = digest.map_or_else(|| r.tag.clone(), str::to_string);
    Ok((r, at))
}

/// The SBOM namespace and name of a repository `<tenant>/<namespace>/<repo>`: the repository with `/` replaced
/// by `.` (api.md 17.7).
pub fn sbom_name(r: &Reference) -> Result<(String, String), String> {
    let parts: Vec<&str> = r.name.split('/').collect();
    let namespace = parts.get(1).copied().unwrap_or("").to_string();
    let name = parts.get(2..).unwrap_or(&[]).join(".");
    check_name(&name).map_err(|e| {
        format!(
            "prego sbom push --oci: the repository `{}` gives the SBOM name `{name}`, and Prego cannot index \
             it: {e}. Nothing was sent",
            r.name
        )
    })?;
    Ok((namespace, name))
}

/// The SBOM version label of a referrer manifest: `oci-<first 16 hex of the digest>`.
pub fn version_label(manifest_digest: &str) -> String {
    let hex = manifest_digest
        .strip_prefix("sha256:")
        .unwrap_or(manifest_digest);
    format!("oci-{}", &hex[..16.min(hex.len())])
}

/// The referrer manifest: the SBOM as its one layer, the empty config, and the image as its subject.
pub fn referrer_manifest(
    d: &Detected,
    sbom_digest: &str,
    sbom_size: u64,
    subject: &Value,
) -> Vec<u8> {
    let mt = media_type(d);
    let title = match d.format {
        "spdx" => "sbom.spdx.json",
        _ => "sbom.cdx.json",
    };
    let m = json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": mt,
        "config": {
            "mediaType": EMPTY_CONFIG,
            "digest": format!("sha256:{}", hex_sha256(EMPTY_BYTES)),
            "size": EMPTY_BYTES.len(),
        },
        "layers": [{
            "mediaType": mt,
            "digest": sbom_digest,
            "size": sbom_size,
            "annotations": {"org.opencontainers.image.title": title},
        }],
        "subject": subject,
    });
    serde_json::to_vec(&m).expect("a JSON value serializes")
}

/// `prego sbom push <file> --oci <image>`.
pub fn push(globals: &[&str], file: &str, image: &str, env: &dyn Env) -> Result<(), String> {
    let (r, at) = parse_image(image)?;
    // Read and check the SBOM before any network call.
    let body = read_document(file)?;
    let d =
        detect(&body).map_err(|e| format!("prego sbom push: {file}: {e}. Nothing was sent."))?;
    let (namespace, name) = sbom_name(&r)?;

    let file_config = FileConfig::load(env).map_err(|e| e.to_string())?;
    if !oci_hosts(&file_config, env).contains(&r.host) {
        return Err(format!(
            "prego: `{}` is not a Prego OCI host. Add it to oci_hosts in ~/.config/prego/config.toml or to \
             PREGO_OCI_HOSTS",
            r.host
        ));
    }
    let config = Config::from_args(globals, env).map_err(|e| e.to_string())?;
    if r.tenant() != config.tenant {
        return Err(format!(
            "prego: the image name must start with the tenant `{}`: {}/<namespace>/<repo>",
            config.tenant, config.tenant
        ));
    }

    let auth_http = Http::with_ca_file(crate::USER_AGENT, config.ca_file.as_deref())
        .map_err(|e| format!("prego: PREGO_CA_FILE: {e}"))?;
    let identity = find_subject_token(&config, env, &auth_http).map_err(|e| e.to_string())?;
    let http = Http::for_transfers(crate::USER_AGENT, config.ca_file.as_deref())
        .map_err(|e| format!("prego: PREGO_CA_FILE: {e}"))?;
    let sleep = std::thread::sleep;
    let base = format!("{}://{}", r.scheme(), r.host);
    let mut reg = Registry::connect(
        &http, &base, &r.name, &config, &identity, None, None, &sleep,
    )?;

    // The subject: the manifest of the image, by tag or digest.
    let (got_type, bytes, header) = reg.get_manifest(&at, MAX_MANIFEST_BYTES)?;
    let subject_digest = format!("sha256:{}", hex_sha256(&bytes));
    if header.as_deref().is_some_and(|h| h != subject_digest)
        || (at.starts_with("sha256:") && at != subject_digest)
    {
        return Err(format!(
            "prego: the manifest of {}@{at} does not match its digest (the content is {subject_digest}). \
             Nothing was sent",
            r.name
        ));
    }
    let subject_type = if got_type.is_empty() {
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["mediaType"].as_str().map(str::to_string))
            .unwrap_or_default()
    } else {
        got_type
    };
    if subject_type.is_empty() {
        return Err(format!(
            "prego: the manifest of {}@{at} has no media type. Nothing was sent",
            r.name
        ));
    }
    let subject = json!({
        "mediaType": subject_type,
        "digest": subject_digest,
        "size": bytes.len(),
    });

    let sbom_digest = format!("sha256:{}", hex_sha256(&body));
    eprintln!(
        "Attaching {} ({} components) to {}/{}@{subject_digest}",
        d.label(),
        d.components,
        r.host,
        r.name
    );
    push_bytes(&mut reg, EMPTY_BYTES, "config")?;
    push_bytes(&mut reg, &body, "sbom")?;
    let manifest = referrer_manifest(&d, &sbom_digest, body.len() as u64, &subject);
    let m = Manifest {
        digest: format!("sha256:{}", hex_sha256(&manifest)),
        media_type: OCI_MANIFEST.into(),
        bytes: manifest,
    };
    reg.put_manifest(&m, None)?;
    eprintln!("Token requests: {}", reg.token_requests());
    println!(
        "{}/{}@{} (referrer of {subject_digest})",
        r.host, r.name, m.digest
    );

    // The registry indexes the referrer as an SBOM version after the push. Read it back.
    let version = version_label(&m.digest);
    let tenant = config.tenant.clone();
    let what = format!("{tenant}/{namespace}/{name}@{version}");
    let api = Api::with_prefix(globals, &tenant, env, "sbom")?;
    let path = format!(
        "{}/{}/{}/{}/info",
        seg(&tenant),
        seg(&namespace),
        seg(&name),
        seg(&version)
    );
    for wait in INDEX_WAITS {
        std::thread::sleep(Duration::from_secs(wait));
        let (res, answer) = api.get_bytes(&path, "application/json", 1024 * 1024)?;
        match res.status {
            200 => {
                let i = parse_json(&answer, &what)?;
                println!(
                    "{what}: indexed ({}, {} components, subject {})",
                    d.label(),
                    text(&i["component_count"]),
                    text(&i["subject"]["ref"])
                );
                return Ok(());
            }
            404 => continue,
            _ => return Err(api_error(&res, &what)),
        }
    }
    Err(format!(
        "prego: {what}: the OCI referrer is stored, but Prego did not index it as an SBOM. The causes: the plan \
         does not include SBOMs, the SBOM count or the storage is at its limit, the document fails the schema \
         check, or the version label is in use. `prego sbom get {what}` shows it if it comes later"
    ))
}

/// Sends a small blob that the repository does not have, from a temporary file.
fn push_bytes(reg: &mut Registry<'_>, bytes: &[u8], label: &str) -> Result<(), String> {
    let digest = format!("sha256:{}", hex_sha256(bytes));
    let size = bytes.len() as u64;
    if reg.has_blob(&digest)? {
        eprintln!("  {label:<6}  {}  exists", &digest[..19]);
        return Ok(());
    }
    let mut tmp = crate::go::publish::TempFile::create(&std::env::temp_dir(), "prego-sbom")?;
    tmp.file
        .write_all(bytes)
        .and_then(|()| tmp.file.flush())
        .map_err(|e| format!("prego: cannot write {}: {e}", tmp.path.display()))?;
    let blob = Blob {
        digest: digest.clone(),
        size,
        source: Source {
            path: tmp.path.clone(),
            offset: 0,
            size,
        },
        verified: true,
    };
    let how = match reg.push_blob(&blob)? {
        BlobResult::Mounted => "mounted".to_string(),
        BlobResult::Uploaded { parts, .. } => format!("uploaded in {parts} part(s)"),
    };
    eprintln!("  {label:<6}  {}  {how}", &digest[..19]);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn images() {
        let (r, at) = parse_image("acme/default/web:1.4.0").unwrap();
        assert_eq!(r.name, "acme/default/web");
        assert_eq!(at, "1.4.0");
        let digest = format!("sha256:{}", "a".repeat(64));
        let (r, at) = parse_image(&format!("127.0.0.1:5000/acme/apps/web/api@{digest}")).unwrap();
        assert_eq!(r.host, "127.0.0.1:5000");
        assert_eq!(at, digest);
        assert_eq!(
            sbom_name(&r).unwrap(),
            ("apps".to_string(), "web.api".to_string())
        );
        assert!(parse_image("acme/default/web").is_err());
        assert!(parse_image("127.0.0.1:5000/acme/default/web").is_err());
        assert!(parse_image("acme/default/web@sha256:abc").is_err());
        assert!(parse_image(&format!("acme/default/web@sha256:{}", "A".repeat(64))).is_err());
    }

    #[test]
    fn labels_and_manifests() {
        let digest = format!("sha256:{}", "0123456789abcdef".repeat(4));
        assert_eq!(version_label(&digest), "oci-0123456789abcdef");
        let d = Detected {
            format: "spdx",
            spec_version: "2.3".into(),
            components: 2,
        };
        let subject = json!({"mediaType": OCI_MANIFEST, "digest": digest, "size": 10});
        let m: Value =
            serde_json::from_slice(&referrer_manifest(&d, "sha256:ff", 7, &subject)).unwrap();
        assert_eq!(m["artifactType"], "application/spdx+json");
        assert_eq!(m["layers"][0]["mediaType"], "application/spdx+json");
        assert_eq!(m["layers"].as_array().unwrap().len(), 1);
        assert_eq!(m["config"]["mediaType"], EMPTY_CONFIG);
        assert_eq!(
            m["config"]["digest"],
            "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        );
        assert_eq!(m["subject"], subject);
    }
}
