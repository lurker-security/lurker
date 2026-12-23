//! Apple encryption operations keep passwords out of argv. hdiutil uses
//! NUL-delimited input, diskutil uses line-delimited input.
use super::{common::*, Action::*, Request, Secrets};
use crate::{AppError, AppResult, VolumeType};
use std::process::Command;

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
        let apfs = source.starts_with("/dev");
        #[cfg(target_os = "macos")]
        let source = if apfs {
            crate::macos::apple_device(&source)?
                .ok_or_else(|| AppError::new("Select an encrypted APFS data volume."))?
        } else {
            source
        };
        let mut command = Command::new(if apfs {
            "/usr/sbin/diskutil"
        } else {
            "/usr/bin/hdiutil"
        });
        if apfs {
            self.only("method json")?;
        } else if !source.is_file() {
            return Err(AppError::new("Choose an Apple disk image."));
        }
        let mut input = Vec::new();
        match self.action {
            MetadataDump if apfs => {
                command.arg("info").arg(source);
            }
            MetadataDump | Check if !apfs => {
                self.only("method json")?;
                let verb = match self.action {
                    Check => "verify",
                    _ => "imageinfo",
                };
                command.arg(verb).arg(source);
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
            ChangeKey | TestKey if apfs => {
                let verb = match self.action {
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
                input = pass_input(secrets, true, self.action == ChangeKey, b'\n')?;
            }
            Check => return Err(AppError::new("Apple check requires an encrypted disk image.")),
            TestKey => return Err(AppError::new("Apple testKey requires an APFS device.")),
            _ => return Err(AppError::new("Unsupported Apple operation.")),
        }
        let output = run_piped(&mut command, &input)?;
        let details = String::from_utf8_lossy(&output);
        if self.has("json") {
            return Ok(
                serde_json::json!({"method":kind.as_str(),"details":details.trim()}).to_string(),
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
