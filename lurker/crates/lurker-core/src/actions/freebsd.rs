#![cfg_attr(not(target_os = "freebsd"), allow(dead_code))]
use super::{common::*, Action::*, Request, Secrets};
use crate::{AppError, AppResult};
use std::{
    io::Write,
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::Command,
};

struct GeliHeader {
    public: serde_json::Value,
    slots: u8,
    salt: String,
}
fn parse_header(text: &str) -> AppResult<GeliHeader> {
    let mut public = serde_json::json!({"method":"geli"});
    let mut salt = None;
    for line in text.lines() {
        let Some((name, value)) = line.trim().split_once(':') else {
            continue;
        };
        match name {
            "version" | "flags" | "ealgo" | "keylen" | "aalgo" | "provsize" | "sectorsize"
            | "keys" | "iterations" => public[name] = value.trim().into(),
            "Salt" => salt = Some(value.trim().to_string()),
            _ => (),
        }
    }
    let invalid = || AppError::new("Missing or invalid GELI metadata.");
    let slots = public["keys"]
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|s| u8::from_str_radix(s, 16).ok())
        .filter(|n| (1..=3).contains(n))
        .ok_or_else(invalid)?;
    if public["provsize"].is_null() || public["sectorsize"].is_null() {
        return Err(invalid());
    }
    Ok(GeliHeader {
        public,
        slots,
        salt: salt.filter(|s| !s.is_empty()).ok_or_else(invalid)?,
    })
}

fn header(p: &Path) -> AppResult<GeliHeader> {
    parse_header(&String::from_utf8_lossy(&run_piped(
        Command::new("/sbin/geli").arg("dump").arg(p),
        &[],
    )?))
}

fn slot(value: Option<&str>) -> AppResult<u8> {
    match value {
        Some("0") => Ok(0),
        Some("1") => Ok(1),
        _ => Err(AppError::new("Select GELI slot 0 or 1.")),
    }
}

fn credential(cmd: &mut Command, path: Option<&Path>, secret: &Secrets) -> AppResult<Vec<u8>> {
    if let Some(file) = path {
        crate::credentials::validate(None, Some(file))?;
        cmd.args(["-p", "-k"])
            .arg(file.canonicalize().map_err(io_error)?);
        Ok(vec![])
    } else {
        cmd.args(["-j", "-"]);
        Ok(format!("{}\n", secret.password(false)?).into_bytes())
    }
}

fn verify(
    provider: &Path,
    index: Option<u8>,
    path: Option<&Path>,
    secret: &Secrets,
) -> AppResult<Vec<u8>> {
    let mut command = Command::new("/sbin/geli");
    command.args(["attach", "-C"]);
    if let Some(n) = index {
        command.arg("-n").arg(n.to_string());
    }
    let input = credential(&mut command, path, secret)?;
    run_piped(command.arg(provider), &input)?;
    Ok(input)
}

impl Request {
    pub(super) fn pefs_test(&self, secrets: &Secrets) -> AppResult<String> {
        self.only("method key-file")?;
        let pefs = crate::trusted_privileged_executable(Path::new("/usr/local/sbin/pefs"))?;
        let mut cmd = Command::new(pefs);
        cmd.args(["showchains", "-f", "-i", "600000"]);
        let input = credential(&mut cmd, self.path("key-file"), secrets)?;
        let output = run_piped(
            cmd.arg(self.paths[0].canonicalize().map_err(io_error)?),
            &input,
        )?;
        if output.is_empty() {
            return Err(AppError::new("No matching PEFS keychain."));
        }
        Ok("Found a matching PEFS keychain.".into())
    }

    pub(crate) fn geli_provider(&self, provider: &Path, secrets: &Secrets) -> AppResult<String> {
        let mut cmd = Command::new("/sbin/geli");
        let current = self.path("key-file");
        let mut input = Vec::new();
        let mut reader = None;
        match self.action {
            MetadataDump => {
                let info = header(provider)?.public;
                return Ok(if self.has("json") {
                    info.to_string()
                } else {
                    format!("{info:#}")
                });
            }
            MetadataBackup => {
                let path = Path::new(self.required("output")?);
                let staged = stage(path)?;
                run_piped(cmd.arg("backup").arg(provider).arg(staged.path()), &[])?;
                header(staged.path())?;
                publish(staged, path)?;
                return Ok("Saved GELI recovery metadata.".into());
            }
            Check | MetadataRestore => {
                self.only("method backup input")?;
                let copy = Path::new(self.required(if self.action == Check {
                    "backup"
                } else {
                    "input"
                })?)
                .canonicalize()
                .map_err(io_error)?;
                if !copy.is_file() {
                    return Err(AppError::new("Choose a regular GELI backup file."));
                }
                let a = header(&copy)?;
                let b = header(provider)?;
                if a.salt != b.salt
                    || ["provsize", "sectorsize", "ealgo", "keylen"]
                        .iter()
                        .any(|&k| a.public[k] != b.public[k])
                {
                    return Err(AppError::new("GELI geometry or salt mismatch."));
                }
                if self.action == Check {
                    return Ok("GELI metadata and geometry match. Credentials unverified.".into());
                }
                cmd.arg("restore").arg(copy);
            }
            Suspend => {
                cmd.arg("suspend");
            }
            Resume => {
                cmd.arg("resume");
                input = credential(&mut cmd, current, secrets)?;
            }
            Resize => {
                let bytes = self
                    .text("old-size")
                    .and_then(|n| n.parse::<u64>().ok())
                    .filter(|&n| n > 0 && n % 512 == 0)
                    .ok_or_else(|| {
                        AppError::new("Pass --old-size in bytes, aligned to a sector.")
                    })?;
                cmd.args(["resize", "-s"]).arg(bytes.to_string());
            }
            TestKey => {
                verify(
                    provider,
                    self.text("key-slot").map(|n| slot(Some(n))).transpose()?,
                    current,
                    secrets,
                )?;
                return Ok("GELI credential verified without attachment.".into());
            }
            RemoveKey => {
                let n = slot(self.text("key-slot"))?;
                if header(provider)?.slots != 3 {
                    return Err(AppError::new("Both GELI slots must be occupied."));
                }
                verify(provider, Some(1 - n), current, secrets)?;
                cmd.args(["delkey", "-n"]).arg(n.to_string());
            }
            AddKey | ChangeKey => {
                self.only("method key-slot new-key-slot key-file new-key-file")?;
                let add = self.action == AddKey;
                let used = header(provider)?.slots;
                let n = if add && !self.has("new-key-slot") {
                    u8::from(used & 1 != 0)
                } else {
                    slot(self.text(if add { "new-key-slot" } else { "key-slot" }))?
                };
                if (used & (1 << n) != 0) == add {
                    return Err(AppError::new(
                        "addKey requires a free slot and changeKey requires an occupied slot.",
                    ));
                }
                input = verify(provider, if add { None } else { Some(n) }, current, secrets)?;
                cmd.args(["setkey", "-n"]).arg(n.to_string());
                if let Some(file) = current {
                    cmd.args(["-p", "-k"])
                        .arg(file.canonicalize().map_err(io_error)?);
                } else {
                    cmd.args(["-j", "-"]);
                }
                if let Some(file) = self.path("new-key-file") {
                    crate::credentials::validate(None, Some(file))?;
                    cmd.args(["-P", "-K"])
                        .arg(file.canonicalize().map_err(io_error)?);
                } else {
                    // GELI can consume two lines in a single read from -j. Supply
                    // -J its own inherited pipe and keep the reader alive to exec.
                    let (read, mut write) = std::io::pipe().map_err(io_error)?;
                    let new = secrets.password(true)?;
                    if new.len() > 1023 {
                        return Err(AppError::new("GELI password exceeds 1023 bytes."));
                    }
                    writeln!(write, "{new}").map_err(io_error)?;
                    let fd = read.as_raw_fd();
                    reader = Some(read);
                    cmd.arg("-J").arg(format!("/dev/fd/{fd}"));
                    // SAFETY: fcntl is async-signal-safe and changes just the
                    // child's descriptor flags, before exec.
                    unsafe {
                        cmd.pre_exec(move || {
                            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                                return Err(std::io::Error::last_os_error());
                            }
                            Ok(())
                        });
                    }
                }
            }
            _ => return Err(AppError::new("Unsupported GELI operation.")),
        }
        run_piped(cmd.arg(provider), &input)?;
        drop(reader);
        Ok(format!("{} completed.", self.action.spec().name))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn geli_dump_filters_secret_fields_and_rejects_unknown_slots() {
        let record="keys: 0x03\nprovsize: 65536\nsectorsize: 4096\nSalt: confidential\nMaster Key: confidential";
        let data = parse_header(record).unwrap();
        assert_eq!(data.slots, 3);
        assert!(!data.public.to_string().contains("confidential"));
        assert!(parse_header(&record.replace("0x03", "0x04")).is_err());
        assert!(slot(Some("2")).is_err());
    }
}
