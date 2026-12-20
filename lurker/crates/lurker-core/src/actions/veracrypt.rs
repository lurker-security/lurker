use super::{common::*, Action::*, Request, Secrets};
use crate::{AppError, AppResult};
use std::{
    io::{self, IsTerminal},
    path::{Path, PathBuf},
    process::Command,
};

fn program() -> AppResult<PathBuf> {
    #[cfg(target_os = "linux")]
    return crate::userspace::veracrypt_program();
    #[cfg(target_os = "macos")]
    return crate::macos::require_veracrypt();
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    return crate::bsd::veracrypt_program();
    #[cfg(any(target_os = "netbsd", target_os = "dragonfly"))]
    Err(AppError::new(
        "The Unix VeraCrypt console is unavailable on this host.",
    ))
}

fn backup_size(path: &Path) -> AppResult<u64> {
    let m = path.symlink_metadata().map_err(io_error)?;
    if !m.is_file() || !matches!(m.len(), 1024 | 131072) {
        return Err(AppError::new(
            "Choose a native VeraCrypt external header backup.",
        ));
    }
    Ok(m.len())
}

impl Request {
    pub(super) fn veracrypt(&self, secrets: &Secrets) -> AppResult<String> {
        let source = self.paths[0].canonicalize().map_err(io_error)?;
        #[cfg(target_os = "linux")]
        if matches!(self.action, ChangeKey | MetadataRestore) && source.is_file() {
            crate::linux_source::require_detached_file(&source)?;
        }
        if self.action == Check {
            self.only("method backup key-file")?;
            let copy = Path::new(self.required("backup")?);
            let size = backup_size(copy)?;
            #[cfg(target_os = "linux")]
            {
                if size != 131072 || !source.is_file() {
                    return Err(AppError::new("Credential checks require a normal file vault and a current-format VeraCrypt backup."));
                }
                // Test only a temporary image with the external header. Never
                // attempt restoration or activation as part of a check.
                let mut temp = tempfile::NamedTempFile::new_in(crate::temporary_directory().map_err(io_error)?).map_err(io_error)?;
                let mut data = std::fs::File::open(copy).map_err(io_error)?;
                if io::copy(&mut data, &mut temp).map_err(io_error)? != size {
                    return Err(AppError::new("Backup length changed."));
                }
                temp.as_file()
                    .set_len(source.metadata().map_err(io_error)?.len())
                    .map_err(io_error)?;
                let mut verify = self.clone();
                verify.paths[0] = temp.path().to_owned();
                verify.action = TestKey;
                verify.options.remove("backup");
                verify.luks(crate::VolumeType::Veracrypt, secrets)?;
                return Ok(
                    "Backup credential verified. Matching the original volume remains unverified."
                        .into(),
                );
            }
            #[cfg(not(target_os = "linux"))]
            {
                if self.has("key-file") || secrets.current.is_some() {
                    return Err(AppError::new(
                        "Backup credential verification requires Linux.",
                    ));
                }
                return Ok(format!("Recognized {size}-byte backup length only. Credentials and source match unverified."));
            }
        }
        if cfg!(target_os = "dragonfly") {
            self.only("method")?;
            let verb = match self.action {
                TestKey | MetadataDump => "--info",
                ChangeKey => "--modify",
                _ => {
                    return Err(AppError::new(
                        "This operation requires the VeraCrypt Unix console.",
                    ))
                }
            };
            let mut cmd = Command::new(crate::trusted_system_executable("tcplay")?);
            return terminal(cmd.arg(verb).arg("--device").arg(source), secrets);
        }
        let mut console = Command::new(program()?);
        console.arg("-t");
        match self.action {
            MetadataDump => {
                let result = run_piped(
                    console
                        .args(["--non-interactive", "--volume-properties"])
                        .arg(source),
                    &[],
                )?;
                let text = String::from_utf8_lossy(&result);
                if text.trim().is_empty() {
                    return Err(AppError::new("Open this VeraCrypt volume first."));
                }
                Ok(if self.has("json") {
                    serde_json::json!({"method":"veracrypt","properties":text.trim()}).to_string()
                } else {
                    text.trim().to_owned()
                })
            }
            ChangeKey => {
                self.only("method key-file new-key-file")?;
                console.arg("--change");
                for (key, arg) in [
                    ("key-file", "--keyfiles"),
                    ("new-key-file", "--new-keyfiles"),
                ] {
                    if let Some(path) = self.path(key) {
                        crate::credentials::validate(None, Some(path))?;
                        console
                            .arg(arg)
                            .arg(crate::credentials::veracrypt_keyfiles(Some(path))?);
                    }
                }
                terminal(console.arg(source), secrets)
            }
            MetadataBackup => {
                let out = Path::new(self.required("output")?);
                let mut staged = stage(out)?;
                let dir =
                    tempfile::tempdir_in(staged.path().parent().unwrap()).map_err(io_error)?;
                let native = dir.path().canonicalize().map_err(io_error)?.join("headers");
                eprintln!(
                    "At the VeraCrypt backup file prompt, enter {}",
                    native.display()
                );
                terminal(console.arg("--backup-headers").arg(source), secrets)?;
                backup_size(&native)?;
                io::copy(
                    &mut std::fs::File::open(native).map_err(io_error)?,
                    &mut staged,
                )
                .map_err(io_error)?;
                publish(staged, out)?;
                Ok("Saved private VeraCrypt recovery headers.".into())
            }
            MetadataRestore => {
                let path = Path::new(self.required("input")?);
                backup_size(path)?;
                eprintln!(
                    "Choose the external backup option in VeraCrypt and enter {}",
                    path.canonicalize().map_err(io_error)?.display()
                );
                terminal(console.arg("--restore-headers").arg(source), secrets)
            }
            _ => Err(AppError::new(
                "This VeraCrypt action requires Linux cryptsetup or DragonFly tcplay.",
            )),
        }
    }
}

// The vendor console must own its password, entropy and confirmation
// prompts. Never synthesize a response stream for destructive operations.
fn terminal(cmd: &mut Command, secrets: &Secrets) -> AppResult<String> {
    if !secrets.interactive || !io::stdin().is_terminal() {
        return Err(AppError::new(
            "Run this action in a terminal to answer VeraCrypt’s native prompts.",
        ));
    }
    if !cmd.status().map_err(io_error)?.success() {
        return Err(AppError::new("The native VeraCrypt operation failed."));
    }
    Ok("Native console finished. Refer to its confirmation for the result.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_regular_native_backup_sizes() {
        let temp = tempfile::NamedTempFile::new_in(crate::temporary_directory().unwrap()).unwrap();
        for size in [0, 512, 1024, 131072, 131073] {
            temp.as_file().set_len(size).unwrap();
            assert_eq!(
                backup_size(temp.path()).is_ok(),
                matches!(size, 1024 | 131072)
            );
        }
    }
}
