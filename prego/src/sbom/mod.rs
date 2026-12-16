//! `prego sbom` and `prego vuln`: SBOMs and vulnerability reports (ADR-0071), on the routes `/v1/sbom/<tenant>/...`
//! and `/v1/vuln/<tenant>/...` of api.md section 17.
//!
//! The client checks a document before the upload as far as it can without the JSON schemas: the size, UTF-8,
//! JSON, and the format and version fields. The registry does the full schema check.

pub mod oci;
pub mod vuln;

use std::io::Write as _;

use prego_auth::http::Body;
use prego_auth::Env;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::env::reference::slug;
use crate::env::{query, text};
use crate::snippet::{api_error, parse_json, seg, Api};

/// The largest SBOM, scan file or VEX document (api.md section 17.2).
pub const MAX_DOCUMENT: usize = 32 * 1024 * 1024;

/// The SBOM formats that the registry accepts (api.md section 17.3).
pub const ACCEPTED: &str = "CycloneDX JSON 1.4, 1.5, 1.6 or 1.7, or SPDX JSON 2.3";

/// How to make an accepted SBOM.
pub const HOW_TO_MAKE: &str = "Make one with, for example, `syft <source> -o cyclonedx-json` or \
                               `trivy <target> --format cyclonedx`";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SbomCommand {
    Push {
        file: String,
        reference: String,
        subject: String,
    },
    /// The SBOM as an OCI referrer of an image (api.md section 17.7).
    PushOci { file: String, image: String },
    /// The SBOM names of a namespace, the versions of one SBOM, or the SBOMs of a subject.
    List {
        scope: String,
        subject: Option<String>,
        json: bool,
    },
    Get {
        reference: String,
        components: bool,
        purl: Option<String>,
        q: Option<String>,
        json: bool,
    },
    Pull {
        reference: String,
        out: Option<String>,
    },
    Search {
        tenant: String,
        purl: Option<String>,
        name: Option<String>,
        json: bool,
    },
    /// The SBOM and CVE badge of each subject (api.md section 17.6).
    Badge {
        tenant: String,
        subjects: Vec<String>,
        json: bool,
    },
}

/// `<tenant>/<name>` (namespace `default`) or `<tenant>/<namespace>/<name>`, with `@<version>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SbomRef {
    pub tenant: String,
    pub namespace: String,
    pub name: String,
    pub version: Option<String>,
}

impl SbomRef {
    pub fn parse(text: &str) -> Result<SbomRef, String> {
        let usage = || {
            format!(
                "bad SBOM reference `{text}`: use <tenant>/<name> or <tenant>/<namespace>/<name>, with \
                 @<version> where it is allowed"
            )
        };
        let (path, version) = match text.split_once('@') {
            Some((p, v)) => (p, Some(v)),
            None => (text, None),
        };
        let parts: Vec<&str> = path.split('/').collect();
        let (tenant, namespace, name) = match parts.as_slice() {
            [t, n] => (*t, "default", *n),
            [t, ns, n] => (*t, *ns, *n),
            _ => return Err(usage()),
        };
        slug("tenant", tenant)?;
        slug("namespace", namespace)?;
        check_name(name)?;
        if let Some(v) = version {
            check_label(v)?;
        }
        Ok(SbomRef {
            tenant: tenant.into(),
            namespace: namespace.into(),
            name: name.into(),
            version: version.map(str::to_string),
        })
    }

    /// `<tenant>/<namespace>/<name>`.
    pub fn long(&self) -> String {
        format!("{}/{}/{}", self.tenant, self.namespace, self.name)
    }

    /// `<tenant>/<namespace>/<name>` encoded for a path.
    pub fn path(&self) -> String {
        format!(
            "{}/{}/{}",
            seg(&self.tenant),
            seg(&self.namespace),
            seg(&self.name)
        )
    }

    /// The version, or an error that names the command.
    pub fn need_version(&self, command: &str, what: &str) -> Result<String, String> {
        self.version.clone().ok_or_else(|| {
            format!(
                "prego {command}: give the {what}: {}@<version>",
                self.long()
            )
        })
    }
}

/// An SBOM name: `[a-z0-9][a-z0-9._-]{0,127}` (api.md section 17.1).
pub fn check_name(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad SBOM name `{s}`: 1 to 128 characters from a-z, 0-9, `.`, `_` and `-`, starting with a letter \
             or a digit"
        ))
    }
}

/// An SBOM version label: `[A-Za-z0-9][A-Za-z0-9._+-]{0,127}` (SemVer or a free label).
pub fn check_label(s: &str) -> Result<(), String> {
    let ok = !s.is_empty()
        && s.len() <= 128
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(format!(
            "bad version `{s}`: 1 to 128 characters from A-Z, a-z, 0-9, `.`, `_`, `+` and `-`, starting with a \
             letter or a digit (for example 1.4.0)"
        ))
    }
}

/// A subject (api.md section 17.1): `<type>:<namespace>/<name>@<version>` or `sha256:<64 hex>`. The registry
/// does not check that the subject exists.
pub fn check_subject(s: &str) -> Result<(), String> {
    let bad = || {
        format!(
            "bad subject `{s}`: use <type>:<namespace>/<name>@<version> (for example cargo:default/core@1.4.0 \
             or oci:default/web@1.4.0) or sha256:<64 lowercase hex>"
        )
    };
    if let Some(hex) = s.strip_prefix("sha256:") {
        let ok = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        return if ok { Ok(()) } else { Err(bad()) };
    }
    let (kind, rest) = s.split_once(':').ok_or_else(bad)?;
    let kind_ok = !kind.is_empty()
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let (path, version) = rest.rsplit_once('@').ok_or_else(bad)?;
    let (namespace, name) = path.split_once('/').ok_or_else(bad)?;
    let clean = |t: &str| {
        !t.is_empty()
            && !t
                .bytes()
                .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    };
    if !kind_ok || !clean(namespace) || !clean(name) || !clean(version) || version.contains('/') {
        return Err(bad());
    }
    Ok(())
}

/// What the client can tell about an SBOM before the upload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// `cyclonedx` or `spdx`.
    pub format: &'static str,
    pub spec_version: String,
    /// The components (CycloneDX, nested too) or the packages (SPDX).
    pub components: usize,
}

impl Detected {
    pub fn label(&self) -> String {
        match self.format {
            "spdx" => format!("SPDX {}", self.spec_version),
            _ => format!("CycloneDX {}", self.spec_version),
        }
    }
}

/// The bytes as text, without a byte order mark, if the size and the encoding are good.
pub(crate) fn document_text<'a>(body: &'a [u8], what: &str) -> Result<&'a str, String> {
    if body.len() > MAX_DOCUMENT {
        return Err(format!(
            "the {what} has {} bytes; it is at most 32 MiB",
            body.len()
        ));
    }
    let text = std::str::from_utf8(body).map_err(|_| format!("the {what} is not UTF-8"))?;
    Ok(text.strip_prefix('\u{feff}').unwrap_or(text))
}

fn count_components(list: &Value) -> usize {
    list.as_array()
        .map(|a| {
            a.iter()
                .map(|c| 1 + count_components(&c["components"]))
                .sum()
        })
        .unwrap_or(0)
}

/// Checks an SBOM before the upload (api.md section 17.3, as far as the client can).
pub fn detect(body: &[u8]) -> Result<Detected, String> {
    let text = document_text(body, "SBOM")?;
    let start = text.trim_start();
    let refuse = |found: &str| format!("this is {found}. Prego accepts {ACCEPTED}. {HOW_TO_MAKE}");
    if start.starts_with('<') {
        return Err(refuse("an XML document"));
    }
    if start.starts_with("SPDXVersion:") {
        return Err(refuse("an SPDX tag-value document"));
    }
    let v: Value =
        serde_json::from_str(start).map_err(|e| format!("the SBOM is not valid JSON: {e}"))?;
    if v.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let spec = v.get("specVersion").and_then(Value::as_str).unwrap_or("");
        if !matches!(spec, "1.4" | "1.5" | "1.6" | "1.7") {
            return Err(refuse(&format!("CycloneDX JSON with specVersion `{spec}`")));
        }
        return Ok(Detected {
            format: "cyclonedx",
            spec_version: spec.to_string(),
            components: count_components(&v["components"]),
        });
    }
    if let Some(spdx) = v.get("spdxVersion").and_then(Value::as_str) {
        if spdx != "SPDX-2.3" {
            return Err(refuse(&format!("SPDX JSON with spdxVersion `{spdx}`")));
        }
        return Ok(Detected {
            format: "spdx",
            spec_version: "2.3".into(),
            components: v["packages"].as_array().map_or(0, Vec::len),
        });
    }
    if v.get("@context").is_some() {
        return Err(refuse("a JSON-LD document (SPDX 3.0 is not accepted)"));
    }
    Err(refuse(
        "JSON with no CycloneDX `bomFormat` and no SPDX `spdxVersion`",
    ))
}

pub(crate) fn hex_sha256(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// A hash as the registry gives it (`<hex>` or `sha256:<hex>`), as `<hex>`.
pub(crate) fn bare_hex(h: &str) -> &str {
    h.trim().strip_prefix("sha256:").unwrap_or(h.trim())
}

/// Reads a document file (or `-` for stdin), at most 32 MiB and one byte more, so that the size check can say
/// that it is too large.
pub(crate) fn read_document(file: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut body = Vec::new();
    let limit = MAX_DOCUMENT as u64 + 1;
    if file == "-" {
        std::io::stdin()
            .take(limit)
            .read_to_end(&mut body)
            .map_err(|e| format!("prego: stdin: {e}"))?;
    } else {
        std::fs::File::open(file)
            .and_then(|f| f.take(limit).read_to_end(&mut body))
            .map_err(|e| format!("prego: {file}: {e}"))?;
    }
    Ok(body)
}

/// Follows `next` cursors with the cursor parameter `cursor` (`after` or `before`). At most 1,000 pages.
pub(crate) fn pages(
    api: &Api,
    base: &str,
    extra: &[(&str, String)],
    cursor: &str,
    limit: u32,
    what: &str,
    mut each: impl FnMut(&Value),
) -> Result<Value, String> {
    let mut next: Option<String> = None;
    let mut last = Value::Null;
    for _ in 0..1000 {
        let mut q: Vec<(&str, String)> = extra.to_vec();
        q.push(("limit", limit.to_string()));
        if let Some(n) = &next {
            q.push((cursor, n.clone()));
        }
        let (_, answer) = api.get_json(&format!("{base}?{}", query(&q)), what)?;
        let items = answer["items"]
            .as_array()
            .ok_or_else(|| format!("prego: {what}: the answer has no items list"))?;
        items.iter().for_each(&mut each);
        let more = answer["next"]
            .as_str()
            .filter(|s| !s.is_empty() && !items.is_empty())
            .map(str::to_string);
        last = answer;
        match more {
            Some(n) => next = Some(n),
            None => break,
        }
    }
    Ok(last)
}

fn api(globals: &[&str], tenant: &str, env: &dyn Env) -> Result<Api, String> {
    Api::with_prefix(globals, tenant, env, "sbom")
}

pub fn run(globals: &[&str], command: &SbomCommand, env: &dyn Env) -> Result<(), String> {
    match command {
        SbomCommand::Push {
            file,
            reference,
            subject,
        } => {
            let r = SbomRef::parse(reference)?;
            let version = r.need_version("sbom push", "version")?;
            check_subject(subject).map_err(|e| format!("prego sbom push: {e}"))?;
            let body = read_document(file)?;
            let d = detect(&body)
                .map_err(|e| format!("prego sbom push: {file}: {e}. Nothing was sent."))?;
            push(
                &api(globals, &r.tenant, env)?,
                &r,
                &version,
                subject,
                &body,
                &d,
            )
        }
        SbomCommand::PushOci { file, image } => oci::push(globals, file, image, env),
        SbomCommand::List {
            scope,
            subject,
            json,
        } => {
            if let Some(s) = subject {
                check_subject(s).map_err(|e| format!("prego sbom list: {e}"))?;
                let (tenant, _) = crate::snippet::reference::parse_scope(scope)?;
                return by_subject(&api(globals, &tenant, env)?, &tenant, s, *json);
            }
            match scope.matches('/').count() {
                0 | 1 => {
                    let (tenant, namespace) = crate::snippet::reference::parse_scope(scope)?;
                    names(&api(globals, &tenant, env)?, &tenant, &namespace, *json)
                }
                _ => {
                    let r = SbomRef::parse(scope)?;
                    if r.version.is_some() {
                        return Err(
                            "prego sbom list: give <tenant>/<namespace>/<name> without @<version>"
                                .into(),
                        );
                    }
                    versions(&api(globals, &r.tenant, env)?, &r, *json)
                }
            }
        }
        SbomCommand::Get {
            reference,
            components,
            purl,
            q,
            json,
        } => {
            let r = SbomRef::parse(reference)?;
            let api = api(globals, &r.tenant, env)?;
            let version = resolve(&api, &r)?;
            if *components || purl.is_some() || q.is_some() {
                list_components(&api, &r, &version, purl.as_deref(), q.as_deref(), *json)
            } else {
                info(&api, &r, &version, *json)
            }
        }
        SbomCommand::Pull { reference, out } => {
            let r = SbomRef::parse(reference)?;
            let api = api(globals, &r.tenant, env)?;
            let version = resolve(&api, &r)?;
            let (hash, body) = pull(&api, &r, &version)?;
            match out {
                Some(path) => crate::snippet::write_bytes_atomic(path, &body)?,
                None => std::io::stdout()
                    .write_all(&body)
                    .map_err(|e| format!("prego: stdout: {e}"))?,
            }
            eprintln!("{}@{version} sha256:{hash}", r.long());
            Ok(())
        }
        SbomCommand::Badge {
            tenant,
            subjects,
            json,
        } => {
            slug("tenant", tenant)?;
            for s in subjects {
                check_subject(s).map_err(|e| format!("prego sbom badge: {e}"))?;
            }
            badge(&api(globals, tenant, env)?, tenant, subjects, *json)
        }
        SbomCommand::Search {
            tenant,
            purl,
            name,
            json,
        } => {
            slug("tenant", tenant)?;
            search(
                &api(globals, tenant, env)?,
                tenant,
                purl.as_deref(),
                name.as_deref(),
                *json,
            )
        }
    }
}

fn push(
    api: &Api,
    r: &SbomRef,
    version: &str,
    subject: &str,
    body: &[u8],
    d: &Detected,
) -> Result<(), String> {
    let path = format!(
        "{}/{}?{}",
        r.path(),
        seg(version),
        query(&[("subject", subject.to_string())])
    );
    let what = format!("{}@{version}", r.long());
    let res = api.send("PUT", &path, Some("application/json"), Body::Bytes(body))?;
    if !(200..300).contains(&res.status) {
        return Err(api_error(&res, &what));
    }
    let answer = parse_json(res.body.as_bytes(), &what)?;
    let s = &answer["sbom"];
    let local = hex_sha256(body);
    let remote = bare_hex(s["sha256"].as_str().unwrap_or(""));
    if remote != local {
        return Err(format!(
            "prego: {what}: the registry sha256 {remote} is not the sha256 of the file ({local})"
        ));
    }
    let subject_ref = s["subject"]["ref"].as_str().unwrap_or(subject);
    if answer["created"] == true {
        println!(
            "{what}: published (sha256:{local}, {}, {} components, subject {subject_ref})",
            d.label(),
            text(&s["component_count"])
        );
    } else {
        println!("{what}: no change, the version has these bytes (sha256:{local})");
    }
    if s["components_indexed"] == false {
        println!(
            "{what}: the SBOM is stored, but its components are not in the component search (the index is \
             full). `prego sbom get --components` still lists them"
        );
    }
    Ok(())
}

/// The version of the reference, or the newest version.
pub(crate) fn resolve(api: &Api, r: &SbomRef) -> Result<String, String> {
    if let Some(v) = &r.version {
        return Ok(v.clone());
    }
    let what = r.long();
    let (_, answer) = api.get_json(&format!("{}/versions?limit=1", r.path()), &what)?;
    answer["items"][0]["version"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| format!("prego: {what}: the SBOM has no version that you can read"))
}

fn names(api: &Api, tenant: &str, namespace: &str, json: bool) -> Result<(), String> {
    let base = format!("{}/{}", seg(tenant), seg(namespace));
    let what = format!("{tenant}/{namespace}");
    let mut all = Vec::new();
    pages(api, &base, &[], "after", 100, &what, |i| {
        all.push(i.clone())
    })?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no SBOMs that you can read");
    }
    for i in &all {
        println!(
            "{what}/{}  {} versions  updated {}",
            text(&i["name"]),
            text(&i["version_count"]),
            text(&i["updated_at"])
        );
    }
    Ok(())
}

fn item_line(prefix: &str, i: &Value) -> String {
    let format = match i["format"].as_str() {
        Some("spdx") => "SPDX",
        _ => "CycloneDX",
    };
    format!(
        "{prefix}@{}  {format} {}  {} components  subject {}  pushed {}",
        text(&i["version"]),
        text(&i["spec_version"]),
        text(&i["component_count"]),
        text(&i["subject"]["ref"]),
        text(&i["pushed_at"])
    )
}

fn versions(api: &Api, r: &SbomRef, json: bool) -> Result<(), String> {
    let what = r.long();
    let mut all = Vec::new();
    pages(
        api,
        &format!("{}/versions", r.path()),
        &[],
        "before",
        100,
        &what,
        |i| all.push(i.clone()),
    )?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no versions that you can read");
    }
    for i in &all {
        println!("{}", item_line(&what, i));
    }
    Ok(())
}

fn by_subject(api: &Api, tenant: &str, subject: &str, json: bool) -> Result<(), String> {
    let path = format!(
        "{}/by-subject?{}",
        seg(tenant),
        query(&[("subject", subject.to_string())])
    );
    let (_, answer) = api.get_json(&path, subject)?;
    let items = answer["items"].as_array().cloned().unwrap_or_default();
    if json {
        println!("{:#}", Value::Array(items));
        return Ok(());
    }
    if items.is_empty() {
        println!("{subject}: no SBOMs that you can read");
    }
    for i in &items {
        let prefix = format!("{tenant}/{}/{}", text(&i["namespace"]), text(&i["name"]));
        println!("{}", item_line(&prefix, i));
    }
    Ok(())
}

fn info(api: &Api, r: &SbomRef, version: &str, json: bool) -> Result<(), String> {
    let what = format!("{}@{version}", r.long());
    let (_, i) = api.get_json(&format!("{}/{}/info", r.path(), seg(version)), &what)?;
    if json {
        println!("{i:#}");
        return Ok(());
    }
    let pushed_by = i["pushed_by"]["principal_id"]
        .as_str()
        .or(i["pushed_by"]["user_id"].as_str())
        .unwrap_or("-");
    println!("{what}");
    println!("  id           {}", text(&i["id"]));
    println!("  subject      {}", text(&i["subject"]["ref"]));
    println!(
        "  format       {} {}",
        text(&i["format"]),
        text(&i["spec_version"])
    );
    println!("  sha256       {}", text(&i["sha256"]));
    println!("  size         {} bytes", text(&i["size_bytes"]));
    println!(
        "  components   {}{}",
        text(&i["component_count"]),
        if i["components_indexed"] == false {
            " (not in the component search: the index is full)"
        } else {
            ""
        }
    );
    println!("  source       {}", text(&i["source"]));
    println!("  pushed       {} by {pushed_by}", text(&i["pushed_at"]));
    println!("  attestation  {}", text(&i["attestation_id"]));
    Ok(())
}

fn component_line(c: &Value) -> String {
    format!(
        "{}@{}  {}",
        text(&c["name"]),
        text(&c["version"]),
        text(&c["purl"])
    )
}

fn list_components(
    api: &Api,
    r: &SbomRef,
    version: &str,
    purl: Option<&str>,
    q: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let what = format!("{}@{version}", r.long());
    let mut extra: Vec<(&str, String)> = Vec::new();
    if let Some(p) = purl {
        extra.push(("purl", p.to_string()));
    }
    if let Some(q) = q {
        extra.push(("q", q.to_string()));
    }
    let mut all = Vec::new();
    let base = format!("{}/{}/components", r.path(), seg(version));
    pages(api, &base, &extra, "after", 1000, &what, |c| {
        all.push(c.clone())
    })?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no components match");
    }
    for c in &all {
        println!("{}", component_line(c));
    }
    Ok(())
}

/// The SBOM document and its sha256 (hex), checked against `X-Prego-Sha256`.
pub(crate) fn pull(api: &Api, r: &SbomRef, version: &str) -> Result<(String, Vec<u8>), String> {
    let what = format!("{}@{version}", r.long());
    let (res, body) = api.get_bytes(
        &format!("{}/{}", r.path(), seg(version)),
        "application/json",
        MAX_DOCUMENT as u64,
    )?;
    if res.status != 200 {
        return Err(api_error(&res, &what));
    }
    let local = hex_sha256(&body);
    if let Some(h) = res.header("x-prego-sha256") {
        if bare_hex(h) != local {
            return Err(format!(
                "prego: {what}: the document has the sha256 {local}, not {} (X-Prego-Sha256). Nothing was \
                 written",
                bare_hex(h)
            ));
        }
    }
    Ok((local, body))
}

fn search(
    api: &Api,
    tenant: &str,
    purl: Option<&str>,
    name: Option<&str>,
    json: bool,
) -> Result<(), String> {
    let (key, value) = match (purl, name) {
        (Some(p), None) => ("purl", p),
        (None, Some(n)) => ("name", n),
        _ => {
            return Err(
                "prego sbom search: give --purl <purl> or --name <name>, one of them".into(),
            )
        }
    };
    let what = format!("{tenant}: {key} {value}");
    let mut all = Vec::new();
    pages(
        api,
        &format!("{}/components", seg(tenant)),
        &[(key, value.to_string())],
        "after",
        100,
        &what,
        |i| all.push(i.clone()),
    )?;
    if json {
        println!("{:#}", Value::Array(all));
        return Ok(());
    }
    if all.is_empty() {
        println!("{what}: no SBOM that you can read has this component");
    }
    for i in &all {
        let s = &i["sbom"];
        println!(
            "{}  in {tenant}/{}/{}@{} (subject {})",
            component_line(&i["component"]),
            text(&s["namespace"]),
            text(&s["name"]),
            text(&s["version"]),
            text(&s["subject"]["ref"])
        );
    }
    Ok(())
}

/// One line for a badge answer: the subject, the newest SBOM version, and the CVE counts after VEX with the age.
pub fn badge_line(tenant: &str, subject: &str, b: &Value) -> String {
    let sbom = match &b["sbom"] {
        Value::Null => "no SBOM".to_string(),
        s => format!(
            "SBOM {tenant}/{}/{}@{}",
            text(&s["namespace"]),
            text(&s["name"]),
            text(&s["version"])
        ),
    };
    let cve = match &b["cve"] {
        Value::Null => "no CVE scan".to_string(),
        c => {
            let counts = vuln::SEVERITIES
                .iter()
                .map(|s| format!("{s} {}", c["counts_after_vex"][*s].as_u64().unwrap_or(0)))
                .collect::<Vec<_>>()
                .join(", ");
            let age = text(&c["age_days"]);
            let stale = if c["stale"] == true { ", stale" } else { "" };
            format!("CVE {counts} (scanned {age} days ago{stale})")
        }
    };
    format!("{subject}  {sbom}  {cve}")
}

fn badge(api: &Api, tenant: &str, subjects: &[String], json: bool) -> Result<(), String> {
    let mut all = Vec::new();
    for s in subjects {
        let path = format!("{}/badge?{}", seg(tenant), query(&[("subject", s.clone())]));
        let (_, answer) = api.get_json(&path, s)?;
        if !json {
            println!("{}", badge_line(tenant, s, &answer));
        }
        all.push(answer);
    }
    if json {
        println!("{:#}", Value::Array(all));
    } else if all.iter().any(|b| !b["cve"].is_null()) {
        println!("{}", vuln::INFORMATIONAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn references() {
        let r = SbomRef::parse("acme/core@1.4.0").unwrap();
        assert_eq!(r.long(), "acme/default/core");
        assert_eq!(r.version.as_deref(), Some("1.4.0"));
        let r = SbomRef::parse("acme/team/web-image@2026.12.16+b7").unwrap();
        assert_eq!(r.long(), "acme/team/web-image");
        assert!(SbomRef::parse("acme").is_err());
        assert!(SbomRef::parse("acme/Core").is_err());
        assert!(SbomRef::parse("acme/core@-1").is_err());
        assert!(SbomRef::parse("acme/core@").is_err());
        assert!(check_label(&"a".repeat(128)).is_ok());
        assert!(check_label(&"a".repeat(129)).is_err());
    }

    #[test]
    fn subjects() {
        for ok in [
            "cargo:default/core@1.4.0",
            "oci:default/team/web@1.4.0",
            "build:ci/app@v1.4.0",
            &format!("sha256:{}", "a".repeat(64)),
        ] {
            assert!(check_subject(ok).is_ok(), "{ok}");
        }
        for bad in [
            "core@1.4.0",
            "cargo:core@1.4.0",
            "cargo:default/core",
            "Cargo:default/core@1",
            "sha256:abc",
            &format!("sha256:{}", "A".repeat(64)),
            "cargo:default/co re@1",
        ] {
            assert!(check_subject(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn formats() {
        let cdx = json!({"bomFormat": "CycloneDX", "specVersion": "1.6",
            "components": [{"name": "a", "components": [{"name": "b"}]}, {"name": "c"}]});
        let d = detect(cdx.to_string().as_bytes()).unwrap();
        assert_eq!(
            (d.format, d.spec_version.as_str(), d.components),
            ("cyclonedx", "1.6", 3)
        );
        assert_eq!(d.label(), "CycloneDX 1.6");
        let spdx = json!({"spdxVersion": "SPDX-2.3", "packages": [{"name": "a"}, {"name": "b"}]});
        let d = detect(spdx.to_string().as_bytes()).unwrap();
        assert_eq!((d.format, d.components), ("spdx", 2));
        let bom = format!(
            "\u{feff}{}",
            json!({"bomFormat": "CycloneDX", "specVersion": "1.4"})
        );
        assert_eq!(detect(bom.as_bytes()).unwrap().components, 0);

        let refused = [
            (r#"<?xml version="1.0"?><bom/>"#.to_string(), "XML"),
            ("SPDXVersion: SPDX-2.3\n".to_string(), "tag-value"),
            (json!({"spdxVersion": "SPDX-2.2"}).to_string(), "SPDX-2.2"),
            (
                json!({"bomFormat": "CycloneDX", "specVersion": "1.3"}).to_string(),
                "`1.3`",
            ),
            (
                json!({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"}).to_string(),
                "SPDX 3.0",
            ),
            (json!({"name": "x"}).to_string(), "no CycloneDX"),
        ];
        for (doc, word) in refused {
            let e = detect(doc.as_bytes()).unwrap_err();
            assert!(e.contains(word), "{e}");
            assert!(e.contains(ACCEPTED), "{e}");
            assert!(e.contains("syft"), "{e}");
        }
        assert!(detect(b"{not json").unwrap_err().contains("not valid JSON"));
        assert!(detect(&[0xff, 0xfe]).unwrap_err().contains("not UTF-8"));
        let big = vec![b' '; MAX_DOCUMENT + 1];
        assert!(detect(&big).unwrap_err().contains("at most 32 MiB"));
    }

    #[test]
    fn badge_lines() {
        let none =
            json!({"subject": {"ref": "cargo:default/core@1.4.0"}, "sbom": null, "cve": null});
        assert_eq!(
            badge_line("acme", "cargo:default/core@1.4.0", &none),
            "cargo:default/core@1.4.0  no SBOM  no CVE scan"
        );
        let both = json!({"sbom": {"namespace": "default", "name": "core", "version": "1.4.0"},
            "cve": {"age_days": 40, "stale": true,
                    "counts_after_vex": {"critical": 0, "high": 2, "medium": 5, "low": 1, "unknown": 0}}});
        assert_eq!(
            badge_line("acme", "cargo:default/core@1.4.0", &both),
            "cargo:default/core@1.4.0  SBOM acme/default/core@1.4.0  CVE critical 0, high 2, medium 5, low 1, \
             unknown 0 (scanned 40 days ago, stale)"
        );
    }

    #[test]
    fn hashes() {
        assert_eq!(bare_hex("sha256:ab"), "ab");
        assert_eq!(bare_hex(" ab "), "ab");
    }
}
