//! Apple encryption operations keep passwords out of argv. hdiutil uses
//! NUL-delimited input, diskutil uses line-delimited input.
use super::{common::*, size_gib, Action::*, Request, Secrets};
use crate::{AppError, AppResult, VolumeType};
use std::{fs::File, io, path::Path, process::Command};

fn pass_input(secrets: &Secrets, current: bool, new: bool, end: u8) -> AppResult<Vec<u8>> {
    let mut bytes = Vec::new();
    for (needed, replacement) in [(current, false), (new, true)] {
        if needed {
            bytes.extend(secrets.password(replacement)?.as_bytes());
            bytes.push(end);
        }
    }
    Ok(bytes)
}

impl Request {
    pub(super) fn apple(&self, kind: VolumeType, secrets: &Secrets) -> AppResult<String> {
        let source = self.paths[0].canonicalize().map_err(io_error)?;
        let apfs = kind == VolumeType::Apfs;
        let mut command = Command::new(if apfs {
            "/usr/sbin/diskutil"
        } else {
            "/usr/bin/hdiutil"
        });
        if apfs {
            self.only("method json")?;
            if !source.starts_with("/dev") {
                return Err(AppError::new(
                    "Select the APFS volume device, e.g. /dev/disk4s1.",
                ));
            }
        } else if !source.is_file() {
            return Err(AppError::new("Choose an Apple disk image."));
        }
        let mut input = Vec::new();
        match self.action {
            MetadataDump if apfs => {
                command.arg("info").arg(source);
            }
            MetadataDump | Check | Resize => {
                self.only("method json size")?;
                let verb = match self.action {
                    Check => "verify",
                    Resize => "resize",
                    _ => "imageinfo",
                };
                command.arg(verb).arg(source);
                if self.action == Resize {
                    let size = self
                        .text("size")
                        .ok_or_else(|| AppError::new("Specify --size."))?;
                    let mib = crate::size::size_gb_to_mib(&size_gib(size)?)?;
                    command.arg("-size").arg(format!("{mib}m"));
                }
                if secrets.current.is_some() {
                    command.arg("-stdinpass");
                    input = pass_input(secrets, true, false, 0)?;
                } else if !secrets.interactive {
                    command.arg("-agentpass");
                }
            }
            ChangeKey if !apfs => {
                self.only("method")?;
                command
                    .arg("chpass")
                    .arg(source)
                    .args(["-oldstdinpass", "-newstdinpass"]);
                input = pass_input(secrets, true, true, 0)?;
            }
            Convert => {
                self.only("method format output")?;
                let format = self
                    .text("format")
                    .filter(|s| matches!(*s, "UDRW" | "UDZO" | "UDRO" | "UDBZ" | "ULFO"))
                    .ok_or_else(|| AppError::new("Choose UDRW, UDZO, UDRO, UDBZ or ULFO."))?;
                let path = Path::new(self.required("output")?);
                let mut staged = stage(path)?;
                let directory =
                    tempfile::tempdir_in(staged.path().parent().unwrap()).map_err(io_error)?;
                let dest = directory.path().join("converted.dmg");
                command
                    .arg("convert")
                    .arg(source)
                    .args(["-format", format, "-encryption", "AES-256", "-o"])
                    .arg(&dest);
                if !secrets.interactive {
                    command.arg("-agentpass");
                }
                // Source and destination prompts belong to DiskImages.framework.
                if !command.status().map_err(io_error)?.success() {
                    return Err(AppError::new("Apple image conversion failed."));
                }
                io::copy(&mut File::open(dest).map_err(io_error)?, &mut staged)
                    .map_err(io_error)?;
                publish(staged, path)?;
                return Ok("Created encrypted image. Original unchanged.".into());
            }
            EnableEncryption | DisableEncryption | ChangeKey | TestKey if apfs => {
                let verb = match self.action {
                    EnableEncryption => "encryptVolume",
                    DisableEncryption => "decryptVolume",
                    ChangeKey => "changePassphrase",
                    _ => "unlockVolume",
                };
                command
                    .args(["apfs", verb])
                    .arg(source)
                    .args(["-user", "disk"]);
                if self.action == TestKey {
                    command.arg("-verify");
                }
                if self.action == ChangeKey {
                    command.args(["-oldStdinpassphrase", "-newStdinpassphrase"]);
                } else {
                    command.arg("-stdinpassphrase");
                }
                input = pass_input(
                    secrets,
                    self.action != EnableEncryption,
                    matches!(self.action, EnableEncryption | ChangeKey),
                    b'\n',
                )?;
            }
            _ => return Err(AppError::new("Unsupported Apple operation.")),
        }
        let output = run_piped(&mut command, &input)?;
        let details = String::from_utf8_lossy(&output);
        if self.has("json") {
            return Ok(
                serde_json::json!({"method":kind.as_str(),"details":details.trim()}).to_string(),
            );
        }
        if matches!(self.action, EnableEncryption | DisableEncryption) {
            return Ok(
                "APFS accepted the operation. Check diskutil apfs list for progress.".into(),
            );
        }
        Ok(if details.trim().is_empty() {
            format!("{} succeeded.", self.action.spec().name)
        } else {
            details.trim().to_owned()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_password_framing() {
        let secrets = Secrets {
            current: Some(" a ".into()),
            new: Some("b".into()),
            ..Default::default()
        };
        assert_eq!(pass_input(&secrets, true, true, 0).unwrap(), b" a \0b\0");
        assert_eq!(pass_input(&secrets, true, true, 10).unwrap(), b" a \nb\n");
        assert_eq!(pass_input(&secrets, false, true, 10).unwrap(), b"b\n");
    }
}
