use super::{Action, Request};
use crate::{AppError, AppResult};
use std::{
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

/// Supplied separately from arguments so neither the help nor OS process
/// listings ever contain passwords. Only the terminal may prompt inline.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Secrets {
    pub current: Option<String>,
    pub new: Option<String>,
    #[serde(skip)]
    pub interactive: bool,
    pub confirmed: bool,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.current.zeroize();
        self.new.zeroize();
    }
}

impl Secrets {
    pub(crate) fn password(&self, new: bool) -> AppResult<String> {
        let entered = if new { &self.new } else { &self.current };
        let value = if let Some(s) = entered {
            s.clone()
        } else if self.interactive {
            let read = crate::file_crypto::prompt_passphrase;
            if new {
                let value = read("New passphrase: ")?;
                if value != read("Confirm new passphrase: ")? {
                    return Err(AppError::new("Passphrases do not match."));
                }
                value
            } else {
                read("Passphrase: ")?
            }
        } else {
            return Err(AppError::new(if new {
                "Enter the new passphrase."
            } else {
                "Enter the passphrase."
            }));
        };
        if value.is_empty() || value.contains(['\0', '\n', '\r']) {
            return Err(AppError::new("Invalid passphrase."));
        }
        Ok(value)
    }
}

pub(crate) fn stage(path: &Path) -> AppResult<tempfile::NamedTempFile> {
    if path.file_name().is_none() || path.symlink_metadata().is_ok() {
        return Err(AppError::new("Choose a new output file."));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    tempfile::Builder::new()
        .prefix(".lurker-")
        .tempfile_in(parent)
        .map_err(io_error)
}
pub(crate) fn publish(file: tempfile::NamedTempFile, path: &Path) -> AppResult<()> {
    file.as_file().sync_all().map_err(io_error)?;
    file.persist_noclobber(path)
        .map_err(|e| io_error(e.error))?;
    Ok(())
}
pub(crate) fn io_error(e: std::io::Error) -> AppError {
    AppError::io("File or process operation failed", e)
}
pub(crate) fn run_piped(cmd: &mut Command, input: &[u8]) -> AppResult<Vec<u8>> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(io_error)?;
    let pipe = child.stdin.take().unwrap().write_all(input);
    let result = child.wait_with_output().map_err(io_error)?;
    if !result.status.success() {
        let details = String::from_utf8_lossy(&result.stderr);
        return Err(AppError::new(format!(
            "{} failed ({}). {}",
            Path::new(cmd.get_program())
                .file_name()
                .unwrap_or_default()
                .to_string_lossy(),
            result.status,
            details.lines().rev().take(3).collect::<Vec<_>>().join(" ")
        )));
    }
    pipe.map_err(io_error)?;
    Ok(result.stdout)
}

impl Request {
    pub fn generate(&self) -> AppResult<String> {
        match self.action {
            Action::GeneratePassphrase => match self.passphrase_options()? {
                None => crate::generate_passphrase(),
                Some(options) => options.generate(),
            },
            Action::GenerateKeyFile => {
                let path = &self.paths[0];
                crate::generate_keyfile(path)?;
                Ok("Created a private 32-byte key file.".into())
            }
            _ => Err(AppError::new("Choose a generation action.")),
        }
    }
}
