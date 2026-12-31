//! The module archive of `prego tf publish`: a reproducible `.tar.gz` of a folder (ADR-0076 item 7).
//!
//! The same files give the same bytes on every machine: the paths are sorted, every entry has the same owner
//! (0:0), the same time and a mode of 0644 or 0755, and the gzip header has no name and no time.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::{Compression, GzBuilder};
use sha2::{Digest, Sha256};

/// At most this many files in one module (ADR-0076 open point 3).
pub const MAX_FILES: usize = 10_000;
/// At most this many bytes in the `.tar.gz` (ADR-0076 open point 3).
pub const MAX_ARCHIVE_BYTES: u64 = 64 * 1024 * 1024;
/// At most this many bytes in all files before compression, so that the archive is made in memory.
pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
/// The time of every entry: 1980-01-01T00:00:00Z (as in zip files; some tools refuse a time of 0).
pub const MTIME: u64 = 315_532_800;

/// Folders that are never in the archive, at any depth.
const SKIP_DIRS: [&str; 2] = [".terraform", ".git"];

#[derive(Debug)]
pub struct Archive {
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// The paths in the archive, in order.
    pub files: Vec<String>,
    /// Paths that were left out (`.terraform/`, `.git/`, `*.tfstate*`), for the message.
    pub skipped: Vec<String>,
    /// Variable files (`*.tfvars`, `*.tfvars.json`) in the archive: they can hold secrets.
    pub var_files: Vec<String>,
}

/// `true` for a file that is never in the archive: Terraform and OpenTofu state (`*.tfstate`,
/// `*.tfstate.backup`, `*.tfstate.<n>.backup`). State can hold secrets in clear text.
fn is_state(name: &str) -> bool {
    name.contains(".tfstate")
}

fn is_var_file(name: &str) -> bool {
    name.ends_with(".tfvars") || name.ends_with(".tfvars.json")
}

/// `true` for a top-level file that makes the folder a module.
fn is_config(name: &str) -> bool {
    [".tf", ".tf.json", ".tofu", ".tofu.json"]
        .iter()
        .any(|e| name.ends_with(e))
}

struct Entry {
    path: String,
    full: PathBuf,
    exec: bool,
}

/// Walks `dir` and returns the files to pack, sorted by path, and the skipped paths.
fn walk(dir: &Path) -> Result<(Vec<Entry>, Vec<String>), String> {
    let mut files = Vec::new();
    let mut skipped = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), String::new())];
    while let Some((d, prefix)) = stack.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for item in rd {
            let item = item.map_err(|e| format!("{}: {e}", d.display()))?;
            let name = item.file_name().into_string().map_err(|n| {
                format!(
                    "{}: the name is not UTF-8",
                    d.join(PathBuf::from(n)).display()
                )
            })?;
            let rel = format!("{prefix}{name}");
            let full = item.path();
            // symlink_metadata: a symbolic link is never followed.
            let meta =
                std::fs::symlink_metadata(&full).map_err(|e| format!("{}: {e}", full.display()))?;
            let ft = meta.file_type();
            if ft.is_dir() {
                if SKIP_DIRS.contains(&name.as_str()) {
                    skipped.push(format!("{rel}/"));
                } else {
                    stack.push((full, format!("{rel}/")));
                }
            } else if ft.is_symlink() {
                return Err(format!(
                    "{rel}: a symbolic link. prego tf publish packs regular files only; copy the file in, or \
                     remove the link"
                ));
            } else if !ft.is_file() {
                return Err(format!("{rel}: not a regular file or a folder"));
            } else if is_state(&name) {
                skipped.push(rel);
            } else {
                files.push(Entry {
                    path: rel,
                    full,
                    exec: is_exec(&meta),
                });
            }
        }
    }
    files.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    skipped.sort();
    Ok((files, skipped))
}

#[cfg(unix)]
fn is_exec(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(not(unix))]
fn is_exec(_: &std::fs::Metadata) -> bool {
    false
}

/// Packs `dir`. The checks come first: a module file in the top folder, the file count, the sizes.
pub fn pack(dir: &Path) -> Result<Archive, String> {
    let meta = std::fs::metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{}: not a folder", dir.display()));
    }
    let (entries, skipped) = walk(dir)?;
    if !entries
        .iter()
        .any(|e| !e.path.contains('/') && is_config(&e.path))
    {
        return Err(format!(
            "{}: not a module: the top folder has no .tf, .tf.json, .tofu or .tofu.json file",
            dir.display()
        ));
    }
    if entries.len() > MAX_FILES {
        return Err(format!(
            "{}: {} files; a module can have at most {MAX_FILES}",
            dir.display(),
            entries.len()
        ));
    }

    let gz = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(6));
    let mut tar = tar::Builder::new(gz);
    tar.mode(tar::HeaderMode::Deterministic);
    let mut total: u64 = 0;
    let mut paths = Vec::with_capacity(entries.len());
    let mut var_files = Vec::new();
    for e in &entries {
        let mut f = std::fs::File::open(&e.full).map_err(|err| format!("{}: {err}", e.path))?;
        let mut data = Vec::new();
        let room = MAX_INPUT_BYTES - total;
        (&mut f)
            .take(room + 1)
            .read_to_end(&mut data)
            .map_err(|err| format!("{}: {err}", e.path))?;
        total += data.len() as u64;
        if total > MAX_INPUT_BYTES {
            return Err(format!(
                "{}: the files have more than {} MiB together; a module archive is made in memory",
                dir.display(),
                MAX_INPUT_BYTES / 1024 / 1024
            ));
        }
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(if e.exec { 0o755 } else { 0o644 });
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(MTIME);
        h.set_entry_type(tar::EntryType::Regular);
        tar.append_data(&mut h, &e.path, data.as_slice())
            .map_err(|err| format!("{}: {err}", e.path))?;
        if is_var_file(e.path.rsplit('/').next().unwrap_or("")) {
            var_files.push(e.path.clone());
        }
        paths.push(e.path.clone());
    }
    let gz = tar.into_inner().map_err(|e| format!("tar: {e}"))?;
    let bytes = gz.finish().map_err(|e| format!("gzip: {e}"))?;
    if bytes.len() as u64 > MAX_ARCHIVE_BYTES {
        return Err(format!(
            "{}: the archive has {} bytes; a module archive can have at most {} MiB",
            dir.display(),
            bytes.len(),
            MAX_ARCHIVE_BYTES / 1024 / 1024
        ));
    }
    let sha256 = hex(&Sha256::digest(&bytes));
    Ok(Archive {
        bytes,
        sha256,
        files: paths,
        skipped,
        var_files,
    })
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Writes the archive to a new file (for `--out`). An existing file is not replaced.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(d: &Path, files: &[(&str, &[u8])]) {
        for (p, b) in files {
            let full = d.join(p);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, b).unwrap();
        }
    }

    fn names(bytes: &[u8]) -> Vec<(String, u32, u64, u64)> {
        let gz = flate2::read::GzDecoder::new(bytes);
        let mut a = tar::Archive::new(gz);
        a.entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let h = e.header();
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    h.mode().unwrap(),
                    h.mtime().unwrap(),
                    h.uid().unwrap(),
                )
            })
            .collect()
    }

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "prego-tf-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn sorted_skips_state_and_is_reproducible() {
        let a = tmp("a");
        tree(
            &a,
            &[
                ("variables.tf", b"variable \"x\" {}"),
                ("main.tf", b"resource \"null_resource\" \"a\" {}"),
                ("modules/sub/main.tf", b"# sub"),
                ("README.md", b"# bastion"),
                ("terraform.tfstate", b"{\"secret\": 1}"),
                ("terraform.tfstate.backup", b"{}"),
                (".terraform/providers/x", b"bin"),
                (".git/HEAD", b"ref"),
                ("prod.tfvars", b"x = 1"),
            ],
        );
        let one = pack(&a).unwrap();
        assert_eq!(
            one.files,
            [
                "README.md",
                "main.tf",
                "modules/sub/main.tf",
                "prod.tfvars",
                "variables.tf"
            ]
        );
        assert_eq!(
            one.skipped,
            [
                ".git/",
                ".terraform/",
                "terraform.tfstate",
                "terraform.tfstate.backup"
            ]
        );
        assert_eq!(one.var_files, ["prod.tfvars"]);
        let listed = names(&one.bytes);
        assert_eq!(listed.len(), 5);
        assert!(listed
            .iter()
            .all(|(_, mode, mtime, uid)| *mode == 0o644 && *mtime == MTIME && *uid == 0));

        // The same files in another folder, written in another order: the same bytes.
        let b = tmp("b");
        tree(
            &b,
            &[
                ("prod.tfvars", b"x = 1"),
                ("modules/sub/main.tf", b"# sub"),
                ("README.md", b"# bastion"),
                ("main.tf", b"resource \"null_resource\" \"a\" {}"),
                ("variables.tf", b"variable \"x\" {}"),
            ],
        );
        let two = pack(&b).unwrap();
        assert_eq!(one.sha256, two.sha256);
        assert_eq!(one.bytes, two.bytes);
        // The gzip header: no time (bytes 4..8), OS 255 (byte 9).
        assert_eq!(&one.bytes[4..8], &[0, 0, 0, 0]);
        assert_eq!(one.bytes[9], 255);
        std::fs::remove_dir_all(&a).unwrap();
        std::fs::remove_dir_all(&b).unwrap();
    }

    #[test]
    fn not_a_module_and_links_are_refused() {
        let d = tmp("c");
        tree(&d, &[("README.md", b"x"), ("sub/main.tf", b"x")]);
        assert!(pack(&d).unwrap_err().contains("not a module"));
        tree(&d, &[("main.tofu", b"x")]);
        assert!(pack(&d).is_ok());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/hostname", d.join("link.tf")).unwrap();
            assert!(pack(&d).unwrap_err().contains("symbolic link"));
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn executable_files_keep_0755() {
        use std::os::unix::fs::PermissionsExt;
        let d = tmp("x");
        tree(&d, &[("main.tf", b"x"), ("scripts/run.sh", b"#!/bin/sh\n")]);
        std::fs::set_permissions(
            d.join("scripts/run.sh"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        let a = pack(&d).unwrap();
        let listed = names(&a.bytes);
        assert_eq!(listed[1].0, "scripts/run.sh");
        assert_eq!(listed[1].1, 0o755);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
