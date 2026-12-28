//! A recovery bundle carries only the backend's fixed metadata files. Paths
//! from an input bundle are never interpreted as filesystem destinations.
use super::{common::*, method_name, Action::*, Request};
use crate::{
    AppError, AppResult,
    VolumeType::{self, *},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{self as unix, MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    version: u8,
    method: String,
    source: String,
    files: Vec<String>,
    digest: String,
}
fn digest(data: &[Vec<u8>]) -> String {
    let hashes = data
        .iter()
        .map(|bytes| crate::sha256::hex_digest(bytes))
        .collect::<String>();
    crate::sha256::hex_digest(hashes.as_bytes())
}
fn paths(kind: VolumeType, root: &Path) -> AppResult<Vec<PathBuf>> {
    let names: &[&str] = match kind {
        Gocryptfs => &["gocryptfs.conf"],
        Cryfs => &["cryfs.config"],
        Cryptomator => &["vault.cryptomator", "masterkey.cryptomator"],
        Pefs => &[".pefs.conf", ".pefs.db"],
        #[cfg(target_os = "netbsd")]
        Cgd => return Ok(vec![crate::bsd::cgd_params(root)?]),
        #[allow(unreachable_patterns)]
        Cgd => {
            let mut name = root.as_os_str().to_owned();
            name.push(".cgdparams");
            return Ok(vec![name.into()]);
        }
        _ => return Err(AppError::new("No sidecar metadata for this method.")),
    };
    if !root.is_dir() {
        return Err(AppError::new("Select the encrypted directory."));
    }
    Ok(names.iter().map(|name| root.join(name)).collect())
}
fn read(path: &Path, link: bool) -> AppResult<Vec<u8>> {
    if link {
        return Ok(fs::read_link(path)
            .map_err(io_error)?
            .as_os_str()
            .as_bytes()
            .to_vec());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io_error)?;
    if !file.metadata().map_err(io_error)?.is_file() {
        return Err(AppError::new("Metadata must be a regular file."));
    }
    let mut data = Vec::new();
    file.take(8 * 1024 * 1024 + 1)
        .read_to_end(&mut data)
        .map_err(io_error)?;
    if data.is_empty() || data.len() > 8 * 1024 * 1024 {
        return Err(AppError::new("Invalid metadata length."));
    }
    Ok(data)
}
fn validate(kind: VolumeType, files: &[Vec<u8>]) -> AppResult<Value> {
    let data = &files[0];
    let invalid = || AppError::new("Invalid encryption metadata.");
    let mut report = json!({"method":method_name(kind),"verified":false,"bytes":data.len()});
    match kind {
        Gocryptfs => {
            let value: Value = serde_json::from_slice(data).map_err(|_| invalid())?;
            if !value["EncryptedKey"].is_string() || !value["Version"].is_number() {
                return Err(invalid());
            }
            report["version"] = value["Version"].clone();
            report["scryptN"] = value["ScryptObject"]["N"].as_u64().into();
            report["features"] = json!(value["FeatureFlags"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|s| s.as_str())
                .filter(|s| s.len() < 64 && s.bytes().all(|b| b.is_ascii_alphanumeric()))
                .collect::<Vec<_>>());
        }
        Cryptomator => {
            let key: Value = serde_json::from_slice(&files[1]).map_err(|_| invalid())?;
            let body = std::str::from_utf8(data)
                .map_err(|_| invalid())?
                .split('.')
                .nth(1)
                .ok_or_else(invalid)?;
            let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(body.trim_end_matches('='))
                .map_err(|_| invalid())?;
            let claims: Value = serde_json::from_slice(&claims).map_err(|_| invalid())?;
            if !claims["format"].is_number() || !key["primaryMasterKey"].is_string() {
                return Err(invalid());
            }
            report["format"] = claims["format"].clone();
            report["scryptCostParam"] = key["scryptCostParam"].as_u64().into();
        }
        Cryfs => {
            if data.len() < 32 {
                return Err(invalid());
            }
            report["config"] = "Encrypted".into();
        }
        Pefs => {
            if data != crate::folder::PEFS_PROFILE.as_bytes() || files[1].is_empty() {
                return Err(invalid());
            }
            report["profile"] = crate::folder::PEFS_PROFILE.into();
        }
        Cgd => {
            let text = std::str::from_utf8(data).map_err(|_| invalid())?;
            #[cfg(target_os = "netbsd")]
            super::cgd::validate_params(text)?;
            if !text.contains("keygen") || !text.contains("algorithm") {
                return Err(invalid());
            }
            for field in [
                "algorithm",
                "iv-method",
                "keylength",
                "verify_method",
                "keygen",
            ] {
                if let Some(token) = text.lines().find_map(|l| {
                    let mut w = l.split_whitespace();
                    if w.next() == Some(field) {
                        w.next()
                    } else {
                        None
                    }
                }) {
                    report[field] = token.trim_end_matches(';').into()
                }
            }
        }
        _ => return Err(invalid()),
    }
    Ok(report)
}

fn install(path: &Path, bytes: &[u8], link: bool) -> AppResult<()> {
    let dir = path
        .parent()
        .ok_or_else(|| AppError::new("Invalid recovery location."))?;
    if let Ok(m) = path.symlink_metadata() {
        if (link && !m.is_symlink()) || (!link && (!m.is_file() || m.nlink() != 1)) {
            return Err(AppError::new("Refusing an unsafe recovery target."));
        }
    }
    let tmp = tempfile::tempdir_in(dir).map_err(io_error)?;
    let file = tmp.path().join("metadata");
    if link {
        unix::symlink(std::ffi::OsStr::from_bytes(bytes), &file).map_err(io_error)?;
    } else {
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&file)
            .map_err(io_error)?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(io_error)?;
    }
    fs::rename(file, path).map_err(io_error)
}

impl Request {
    pub(super) fn metadata(&self, kind: VolumeType) -> AppResult<String> {
        self.only("method input output backup json")?;
        let root = self.paths[0].canonicalize().map_err(io_error)?;
        let paths = paths(kind, &root)?;
        let link = |i: usize| kind == Pefs && i == 0;
        let source = crate::sha256::hex_digest(root.as_os_str().as_bytes());
        let method = method_name(kind).to_owned();
        if matches!(self.action, MetadataBackup | MetadataRestore) {
            let active = if kind.is_directory() && kind != Pefs {
                crate::folder::list_active_volumes()?
            } else {
                crate::list_active_volumes()?
            };
            if active.iter().any(|v| super::matches_session(v, &root)) {
                return Err(AppError::new("Close the source first."));
            }
        }
        let current = || {
            paths
                .iter()
                .enumerate()
                .map(|(i, p)| read(p, link(i)))
                .collect::<AppResult<Vec<_>>>()
        };
        match self.action {
            MetadataDump => {
                let report = validate(kind, &current()?)?;
                Ok(if self.has("json") {
                    report.to_string()
                } else {
                    format!("{report:#}")
                })
            }
            MetadataBackup => {
                let files = current()?;
                validate(kind, &files)?;
                let bundle = Bundle {
                    source,
                    method,
                    version: 1,
                    digest: digest(&files),
                    files: files.iter().map(|v| STANDARD.encode(v)).collect(),
                };
                let output = Path::new(self.required("output")?);
                let mut file = stage(output)?;
                serde_json::to_writer(&mut file, &bundle)
                    .map_err(|_| AppError::new("Cannot encode metadata."))?;
                publish(file, output)?;
                Ok("Saved private recovery metadata.".into())
            }
            Check | MetadataRestore => {
                let restore = self.action == MetadataRestore;
                let input = Path::new(self.required(if restore { "input" } else { "backup" })?);
                let invalid = || {
                    AppError::new(
                        "Recovery bundle does not match the method, target path or checksum.",
                    )
                };
                let bundle: Bundle =
                    serde_json::from_slice(&read(input, false)?).map_err(|_| invalid())?;
                if bundle.version != 1
                    || bundle.source != source
                    || bundle.method != method
                    || bundle.files.len() != paths.len()
                {
                    return Err(invalid());
                }
                let files = bundle
                    .files
                    .iter()
                    .map(|s| STANDARD.decode(s).map_err(|_| invalid()))
                    .collect::<AppResult<Vec<_>>>()?;
                if digest(&files) != bundle.digest {
                    return Err(invalid());
                }
                validate(kind, &files)?;
                if !restore {
                    return Ok(format!("Bundle checksum, method and source path match. Current metadata: {}. Credentials unverified.",match current(){Ok(v) if v==files=>"identical",Ok(_)=>"different",Err(_)=>"unavailable"}));
                }
                // Capture all originals before changing any member of a pair.
                let old = paths
                    .iter()
                    .enumerate()
                    .map(|(i, p)| match p.symlink_metadata() {
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                        _ => read(p, link(i)).map(Some),
                    })
                    .collect::<AppResult<Vec<_>>>()?;
                for (i, path) in paths.iter().enumerate() {
                    if let Err(error) = install(path, &files[i], link(i)) {
                        for j in (0..i).rev() {
                            if let Some(bytes) = &old[j] {
                                install(&paths[j], bytes, link(j))?
                            } else {
                                fs::remove_file(&paths[j]).map_err(io_error)?
                            }
                        }
                        return Err(error);
                    }
                }
                Ok("Recovery metadata restored. Credentials unverified.".into())
            }
            _ => Err(AppError::new("Unsupported recovery operation.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pefs_metadata_requires_the_same_profile_as_open() {
        let profile = b"aes256-xts:600000".to_vec();
        let database = b"private verifier".to_vec();
        let report = validate(Pefs, &[profile.clone(), database.clone()]).unwrap();
        assert_eq!(report["profile"], "aes256-xts:600000");
        assert!(!report.to_string().contains("private verifier"));
        assert!(validate(Pefs, &[b"aes256-xts:1".to_vec(), database]).is_err());
        assert!(validate(Pefs, &[profile, Vec::new()]).is_err());
    }

    #[test]
    fn metadata_projection_omits_secrets() {
        let input=br#"{"Version":2,"EncryptedKey":"sensitive","ScryptObject":{"N":65536,"Salt":"sensitive"}}"#.to_vec();
        let result = validate(Gocryptfs, &[input]).unwrap().to_string();
        assert!(result.contains("65536"));
        assert!(!result.contains("sensitive"));
    }
}
