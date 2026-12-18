//! LUKS maintenance uses only cryptsetup verbs and independently checks the
//! selected header, active mapper and slot before a mutation.
use super::{common::*, method_name, route::luks_header, size_gib, Action::*, Request, Secrets};
use crate::{
    keyslots::{self, Layout},
    *,
};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    process::Command,
};

fn tool(verb: &str) -> AppResult<Command> {
    let mut cmd = Command::new(trusted_system_executable("cryptsetup")?);
    cmd.env("LC_ALL", "C").arg(verb);
    Ok(cmd)
}
fn report(source: &Path) -> AppResult<(Layout, Value)> {
    let raw = run_piped(tool("luksDump")?.arg(source), &[])?;
    let text = String::from_utf8_lossy(&raw);
    let field = |key: &str| {
        text.lines().find_map(|line| {
            line.trim()
                .split_once(':')
                .filter(|(k, _)| *k == key)
                .map(|(_, v)| v.trim())
        })
    };
    let (layout, details) = if field("Version") == Some("2") {
        let raw = run_piped(
            tool("luksDump")?.arg("--dump-json-metadata").arg(source),
            &[],
        )?;
        let layout = keyslots::parse_luks2(&raw)?;
        let metadata: Value =
            serde_json::from_slice(&raw).map_err(|_| AppError::new("Invalid header metadata."))?;
        (layout, metadata)
    } else {
        (keyslots::parse_luks1(&text)?, Value::Null)
    };
    let slots=(0..if layout.version==1{8}else{32}).map(|id|{
        let kdf=&details["keyslots"][id.to_string()]["kdf"];
        json!({"id":id,"state":if layout.bound.contains(&id){"active"}else if layout.slots.contains(&id){"unbound"}else{"inactive"},
            "kdf":kdf["type"],"iterations":kdf["iterations"],"memory":kdf["memory"],"time":kdf["time"]})
    }).collect::<Vec<_>>();
    let info = json!({"method":format!("luks{}",layout.version),"uuid":field("UUID"),"cipher":field("Cipher name").or_else(||field("cipher")),"keyslots":slots});
    Ok((layout, info))
}

fn auth(req: &Request, secrets: &Secrets, new: bool) -> AppResult<Vec<u8>> {
    let file = req.path(if new { "new-key-file" } else { "key-file" });
    if let Some(path) = file {
        credentials::validate(None, Some(path))?;
        return keyslots::credential(None, Some(path), "", false);
    }
    Ok(secrets.password(new)?.into_bytes())
}
fn key(cmd: &mut Command, data: &[u8]) {
    cmd.args(["--key-file", "-", "--keyfile-size", &data.len().to_string()]);
}
fn test(source: &Path, slot: Option<u8>, data: &[u8], vc: bool) -> AppResult<()> {
    let mut cmd = tool("open")?;
    cmd.args([
        "--test-passphrase",
        "--type",
        if vc { "tcrypt" } else { "luks" },
    ]);
    if vc {
        cmd.args(["--veracrypt", "--batch-mode"]);
    }
    if let Some(slot) = slot {
        cmd.arg("--key-slot").arg(slot.to_string());
    }
    if !vc {
        key(&mut cmd, data);
    }
    run_piped(cmd.arg(source), data)?;
    Ok(())
}
fn backup(source: &Path, path: &Path) -> AppResult<()> {
    let mut out = stage(path)?;
    let dir = tempfile::tempdir_in(out.path().parent().unwrap()).map_err(io_error)?;
    let binary = dir.path().join("header");
    run_piped(
        tool("luksHeaderBackup")?
            .arg(source)
            .arg("--header-backup-file")
            .arg(&binary),
        &[],
    )?;
    let mut header = File::open(&binary).map_err(io_error)?;
    io::copy(&mut header, &mut out).map_err(io_error)?;
    publish(out, path)
}
fn closed(source: &Path) -> AppResult<()> {
    if source.is_file() {
        let _file = crate::linux_source::lock_file_source(source)?;
        let mounts = run_piped(
            Command::new(trusted_system_executable("losetup")?)
                .arg("-j")
                .arg(source),
            &[],
        )?;
        if !mounts.is_empty() {
            return Err(AppError::new("Close all attachments first."));
        }
    } else if !crate::linux::active_lurker_mappers_for_block_device(source)?.is_empty()
        || crate::linux::find_mountpoint_for_source(source)?.is_some()
    {
        return Err(AppError::new("Close and unmount the device first."));
    }
    Ok(())
}
fn sibling(source: &Path, suffix: &str) -> PathBuf {
    let mut path = source.as_os_str().to_owned();
    path.push(suffix);
    path.into()
}

impl Request {
    fn rotate(&self, secrets: &Secrets, source: &Path) -> AppResult<String> {
        self.only("method key-slot key-file new-key-file upgrade-kdf")?;
        let old = self
            .text("key-slot")
            .and_then(|v| v.parse::<u8>().ok())
            .ok_or_else(|| AppError::new("Choose the current --key-slot N."))?;
        let (layout, _) = report(source)?;
        if !layout.bound.contains(&old) {
            return Err(AppError::new("Choose a bound keyslot."));
        }
        let mut input = auth(self, secrets, false)?;
        test(source, Some(old), &input, false)?;
        let kdf = crate::workflow::luks_keyslot_kdf_args(layout.cipher, layout.version);
        if self.has("upgrade-kdf") {
            if layout.version != 2 || self.has("new-key-file") || secrets.new.is_some() {
                return Err(AppError::new(
                    "A KDF upgrade requires LUKS2 and the existing credential only.",
                ));
            }
            let mut cmd = tool("luksConvertKey")?;
            key(&mut cmd, &input);
            run_piped(
                cmd.args(kdf)
                    .arg("--key-slot")
                    .arg(old.to_string())
                    .arg(source),
                &input,
            )?;
            test(source, Some(old), &input, false)?;
            return Ok(format!("Upgraded and verified slot {old}."));
        }
        let next = (0..if layout.version == 1 { 8 } else { 32 })
            .find(|v| !layout.slots.contains(v))
            .ok_or_else(|| AppError::new("A spare keyslot is required."))?;
        let new = auth(self, secrets, true)?;
        if new == input {
            return Err(AppError::new("Choose a different replacement credential."));
        }
        let mut cmd = tool("luksAddKey")?;
        key(&mut cmd, &input);
        cmd.args(kdf)
            .args([
                "--key-slot",
                &old.to_string(),
                "--new-key-slot",
                &next.to_string(),
                "--new-keyfile",
                "-",
                "--new-keyfile-size",
                &new.len().to_string(),
            ])
            .arg(source);
        input.extend_from_slice(&new);
        run_piped(&mut cmd, &input)?;
        test(source, Some(next), &new, false).map_err(|e| {
            AppError::new(format!(
                "Slot {next} failed verification. Original slot {old} retained. {e}"
            ))
        })?;
        let mut cmd = tool("luksKillSlot")?;
        key(&mut cmd, &new);
        run_piped(
            cmd.arg("--verify-passphrase")
                .arg(source)
                .arg(old.to_string()),
            &new,
        )
        .map_err(|e| {
            AppError::new(format!(
                "Verified slot {next}. Failed to retire slot {old}. {e}"
            ))
        })?;
        Ok(format!("Replaced slot {old} with verified slot {next}."))
    }

    fn mapping(&self, secrets: &Secrets) -> AppResult<String> {
        let target = &self.paths[0];
        let sessions = crate::list_active_volumes()?;
        let mut matching = sessions.iter().filter(|v| {
            super::matches_session(v, target)
                && v.mapper_path.starts_with("/dev/mapper")
                && v.mapper_name.starts_with("lurker_")
        });
        let volume = matching
            .next()
            .ok_or_else(|| AppError::new("Select an active Lurker LUKS mapping."))?;
        if matching.next().is_some() {
            return Err(AppError::new("Ambiguous session."));
        }
        let name = &volume.mapper_name;
        let status = run_piped(tool("status")?.arg(name), &[])?;
        let text = String::from_utf8_lossy(&status);
        let field = |key: &str| {
            text.lines()
                .find_map(|l| l.trim().strip_prefix(key).map(str::trim))
        };
        let method = field("type:").unwrap_or("").to_ascii_lowercase();
        if !matches!(method.as_str(), "luks1" | "luks2")
            || self.method().is_some_and(|m| m != method)
        {
            return Err(AppError::new("Target is not the expected LUKS mapping."));
        }
        match self.action {
            Suspend => {
                run_piped(tool("luksSuspend")?.arg(name), &[])?;
            }
            Resume => {
                let input = auth(self, secrets, false)?;
                let mut cmd = tool("luksResume")?;
                key(&mut cmd, &input);
                run_piped(cmd.arg(name), &input)?;
            }
            Resize => {
                let size = self
                    .text("size")
                    .ok_or_else(|| AppError::new("LUKS resize requires --size."))?;
                let sectors = crate::size::size_gb_to_mib(&size_gib(size)?)? * 2048;
                let current = field("size:")
                    .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
                    .ok_or_else(|| AppError::new("Cannot determine mapping size."))?;
                if current >= sectors {
                    return Err(AppError::new("Resize only grows mappings."));
                }
                run_piped(
                    tool("resize")?
                        .arg(name)
                        .arg("--size")
                        .arg(sectors.to_string()),
                    &[],
                )?;
                return Ok(format!("Mapping grew from {current} to {sectors} sectors. Backing storage and filesystem unchanged."));
            }
            _ => unreachable!(),
        }
        Ok(format!("{} complete for {name}.", self.action.spec().name))
    }

    pub(super) fn luks(&self, kind: VolumeType, secrets: &Secrets) -> AppResult<String> {
        if matches!(self.action, Suspend | Resume | Resize) {
            return self.mapping(secrets);
        }
        let source = self.paths[0].canonicalize().map_err(io_error)?;
        if crate::linux::source_kind_for_path(&source).is_none() {
            return Err(AppError::new("Select a file or device."));
        }
        let actual = luks_header(&source);
        let header = self.path("header");
        if self.action != Convert && kind != VolumeType::Auto && actual.is_some_and(|a| a != kind) {
            return Err(AppError::new("Conflicting encryption method."));
        }
        if matches!(
            self.action,
            MetadataRestore
                | MetadataRepair
                | Convert
                | EnableEncryption
                | DisableEncryption
                | ReplaceEncryption
        ) {
            closed(&source)?;
        }
        match self.action {
            TestKey => {
                let slot = self.text("key-slot").and_then(|s| s.parse().ok());
                if kind == VolumeType::Veracrypt {
                    self.only("method key-file")?;
                    // TCRYPT mixes --key-file into the password. For a password alone
                    // cryptsetup expects line input, never --key-file -.
                    if let Some(file) = self.path("key-file") {
                        credentials::validate(None, Some(file))?;
                        run_piped(
                            tool("open")?
                                .args([
                                    "--test-passphrase",
                                    "--type",
                                    "tcrypt",
                                    "--veracrypt",
                                    "--batch-mode",
                                    "--key-file",
                                ])
                                .arg(file.canonicalize().map_err(io_error)?)
                                .arg(&source),
                            b"\n",
                        )?;
                        return Ok("Credential verified. No mapping created.".into());
                    }
                }
                test(
                    &source,
                    slot,
                    &auth(self, secrets, false)?,
                    kind == VolumeType::Veracrypt,
                )?;
                return Ok("Credential verified. No mapping created.".into());
            }
            ChangeKey => return self.rotate(secrets, &source),
            MetadataDump => {
                let (_, info) = report(&source)?;
                return Ok(if self.has("json") {
                    info.to_string()
                } else {
                    format!("{info:#}")
                });
            }
            MetadataBackup => backup(&source, Path::new(self.required("output")?))?,
            MetadataRestore | Check => {
                self.only("method backup input")?;
                let file = Path::new(self.required(if self.action == Check {
                    "backup"
                } else {
                    "input"
                })?)
                .canonicalize()
                .map_err(io_error)?;
                let (_, backup) = report(&file)?;
                let matches = report(&source).ok().map(|(_, target)| {
                    backup["uuid"].is_string()
                        && backup["uuid"] == target["uuid"]
                        && backup["method"] == target["method"]
                });
                if matches == Some(false) {
                    return Err(AppError::new("Header UUID or method mismatch."));
                }
                if self.action == Check {
                    return Ok(format!(
                        "Valid header. Target match: {}. Credentials unverified.",
                        if matches == Some(true) {
                            "yes"
                        } else {
                            "unknown"
                        }
                    ));
                }
                if matches != Some(true) {
                    return Err(AppError::new(
                        "Cannot confirm target UUID. Restore refused.",
                    ));
                }
                run_piped(
                    tool("luksHeaderRestore")?
                        .arg("--batch-mode")
                        .arg(&source)
                        .arg("--header-backup-file")
                        .arg(file),
                    &[],
                )?;
            }
            MetadataRepair => {
                let output = sibling(&source, ".before-repair");
                let mut copy = stage(&output)?;
                let mut file = File::open(&source)
                    .map_err(io_error)?
                    .take(32 * 1024 * 1024);
                io::copy(&mut file, &mut copy).map_err(io_error)?;
                publish(copy, &output)?;
                run_piped(
                    tool("repair")?
                        .args(["--batch-mode", "--type", method_name(kind)])
                        .arg(&source),
                    &[],
                )?;
                return Ok(format!(
                    "Repair completed. Original leading 32 MiB saved at {}.",
                    output.display()
                ));
            }
            Convert => {
                self.only("method")?;
                let dest = self
                    .text("method")
                    .ok_or_else(|| AppError::new("Choose --method luks1 or luks2."))?;
                if actual.is_none() || actual == Some(kind) {
                    return Err(AppError::new("Select a different LUKS version."));
                }
                let copy = sibling(&source, ".before-convert");
                backup(&source, &copy)?;
                run_piped(
                    tool("convert")?
                        .args(["--batch-mode", "--type", dest])
                        .arg(&source),
                    &[],
                )?;
                return Ok(format!(
                    "Converted to {dest}. Header saved at {}.",
                    copy.display()
                ));
            }
            EnableEncryption | DisableEncryption | ReplaceEncryption => {
                let mut cmd = tool("reencrypt")?;
                if self.action == EnableEncryption {
                    if actual.is_some() || self.has("reduce-device-size") == header.is_some() {
                        return Err(AppError::new("Choose a new --header or specify verified unused tail space with --reduce-device-size."));
                    }
                    cmd.args(["--encrypt", "--type", "luks2"]);
                    if let Some(v) = self.text("reduce-device-size") {
                        let mib = crate::size::size_gb_to_mib(&size_gib(v)?)?;
                        cmd.args(["--reduce-device-size", &format!("{mib}M")]);
                    }
                } else if self.action == DisableEncryption {
                    self.required("header")?;
                    cmd.arg("--decrypt");
                } else if let Some(cipher) = self.text("cipher") {
                    cmd.arg("--cipher").arg(format!("{cipher}-xts-plain64"));
                }
                if let Some(h) = header {
                    let used = h.symlink_metadata().is_ok();
                    if used
                        && (self.action == EnableEncryption
                            || actual.is_some()
                            || !h.is_file()
                            || luks_header(h) != Some(kind))
                    {
                        return Err(AppError::new("Unsafe detached header selection."));
                    }
                    cmd.arg("--header").arg(h);
                }
                let pass = secrets.password(self.action == EnableEncryption)?;
                key(&mut cmd, pass.as_bytes());
                run_piped(cmd.arg("--batch-mode").arg(&source), pass.as_bytes())?;
            }
            _ => return Err(AppError::new("Unsupported LUKS maintenance action.")),
        }
        Ok(format!("{} complete.", self.action.spec().name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Requires cryptsetup. Formats only a private temporary file, never activates a mapping."]
    fn disposable_headers() {
        let dir = tempfile::tempdir().unwrap();
        for version in ["luks1", "luks2"] {
            let source = dir.path().join(version);
            File::create_new(&source)
                .unwrap()
                .set_len(64 * 1024 * 1024)
                .unwrap();
            let mut format = tool("luksFormat").unwrap();
            format.args([
                "--batch-mode",
                "--type",
                version,
                "--pbkdf",
                "pbkdf2",
                "--pbkdf-force-iterations",
                "12000",
            ]);
            key(&mut format, b"test");
            run_piped(format.arg(&source), b"test").unwrap();
            let (layout, info) = report(&source).unwrap();
            assert_eq!(layout.bound, [0]);
            assert_eq!(info["method"], version);
            test(&source, Some(0), b"test", false).unwrap();
            assert!(test(&source, Some(0), b"wrong", false).is_err());
            let path = sibling(&source, ".backup");
            backup(&source, &path).unwrap();
            assert_eq!(report(&path).unwrap().1, info);
            assert!(backup(&source, &path).is_err());
        }
    }
}
