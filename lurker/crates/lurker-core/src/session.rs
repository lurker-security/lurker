//! A selected row is a snapshot, never authority to operate on a device.
use crate::{
    ActiveVolume, AppError, AppResult, CommandAction, Output, PrivilegeMode, UnmountCommand,
    VolumeType,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SessionOperation {
    Mount(PathBuf),
    Unmount,
    Close,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionCommand {
    pub session: ActiveVolume,
    pub operation: SessionOperation,
}

impl ActiveVolume {
    pub fn directory_method(&self) -> Option<VolumeType> {
        self.backend
            .as_deref()
            .and_then(VolumeType::parse)
            .filter(|v| v.is_directory())
    }

    pub fn state(&self) -> &'static str {
        if self.mountpoint.is_some() {
            "Mounted"
        } else if self.directory_method().is_some() {
            "Closing"
        } else {
            "Opened"
        }
    }

    pub fn source(&self) -> &Path {
        self.source_path.as_deref().unwrap_or(&self.mapper_path)
    }

    pub fn category(&self) -> &'static str {
        if self.directory_method().is_some() {
            "Directory"
        } else {
            "Vault"
        }
    }

    fn close_command(&self) -> UnmountCommand {
        let mut target = self.source().to_owned();
        if cfg!(target_os = "linux")
            && self
                .backend
                .as_deref()
                .is_some_and(|b| b.starts_with("cryptsetup"))
        {
            // Tagged mappings need not have the default name for their source.
            target = self.mapper_path.clone();
        }
        let volume_type = self
            .directory_method()
            .unwrap_or(match self.backend.as_deref() {
                Some("diskutil") => VolumeType::Apfs,
                Some("hdiutil") => VolumeType::Apple,
                Some("veracrypt-macfuse") => VolumeType::Veracrypt,
                _ => VolumeType::Auto,
            });
        UnmountCommand {
            target,
            volume_type,
            privilege_mode: self.privilege_mode,
            assert_file_vault: false,
            force: false,
            tag: None,
        }
    }
}

impl SessionCommand {
    pub fn requires_authorization(&self) -> bool {
        !cfg!(target_os = "macos") && self.session.privilege_mode == PrivilegeMode::Privileged
    }

    pub fn validate(&self) -> AppResult<()> {
        use SessionOperation::*;
        let row = &self.session;
        if row.privilege_mode == PrivilegeMode::Unknown || !row.source().is_absolute() {
            return Err(AppError::new("Cannot verify the session owner or source."));
        }
        match &self.operation {
            Mount(_) if row.directory_method().is_some() => {
                Err(AppError::new("Use mount to open an encrypted directory."))
            }
            Mount(_) if row.mountpoint.is_some() => {
                Err(AppError::new("Session is already mounted."))
            }
            Mount(path) if !path.is_absolute() => Err(AppError::new("Use an absolute mountpoint.")),
            Unmount if row.mountpoint.is_none() => Err(AppError::new("Session is not mounted.")),
            _ => Ok(()),
        }
    }

    pub fn run(&self, output: Output) -> AppResult<()> {
        self.validate()?;
        let row = &self.session;
        if !crate::list_active_volumes()?.contains(row) {
            return Err(AppError::new(
                "The session changed. Refresh the list and try again.",
            ));
        }
        let close = row.close_command();
        if matches!(self.operation, SessionOperation::Close) || row.directory_method().is_some() {
            return crate::run(CommandAction::Unmount(close), output);
        }
        let destination = match &self.operation {
            SessionOperation::Mount(path) => Some(path.as_path()),
            SessionOperation::Unmount => None,
            SessionOperation::Close => unreachable!(),
        };
        #[cfg(target_os = "linux")]
        if row.privilege_mode == PrivilegeMode::Unprivileged {
            crate::userspace::change_session(row, destination)?;
        } else {
            crate::workflow::change_session(row, close, destination, output.clone())?;
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        crate::bsd::change_session(row, destination)?;
        #[cfg(target_os = "macos")]
        {
            let _ = destination;
            return Err(AppError::new(
                "Filesystem-only changes are unavailable on this host.",
            ));
        }
        #[cfg(not(target_os = "macos"))]
        {
            output.success(if destination.is_some() {
                "Vault mounted."
            } else {
                "Filesystem unmounted. Vault remains open."
            });
            Ok(())
        }
    }
}

#[test]
fn session_transitions_follow_observed_state_and_authority() {
    use SessionOperation::*;
    let mut cmd = SessionCommand {
        session: serde_json::from_value(serde_json::json!({
            "mapper_name":"vault", "mapper_path":"/raw", "source_path":"/vault",
            "privilege_mode":"unprivileged", "backend":"lurker-luks"
        }))
        .unwrap(),
        operation: Mount("/view".into()),
    };
    assert_eq!(cmd.session.state(), "Opened");
    cmd.validate().unwrap();
    cmd.operation = Unmount;
    assert!(cmd.validate().is_err());
    cmd.session.mountpoint = Some("/view".into());
    assert_eq!(cmd.session.state(), "Mounted");
    cmd.validate().unwrap();
    cmd.operation = Mount("/other".into());
    assert!(cmd.validate().is_err());
    cmd.session.mountpoint = None;
    cmd.session.backend = Some("cryfs".into());
    assert_eq!(cmd.session.category(), "Directory");
    assert_eq!(cmd.session.state(), "Closing");
    assert!(cmd.validate().is_err());
    cmd.operation = Close;
    cmd.validate().unwrap();
    cmd.session.privilege_mode = PrivilegeMode::Unknown;
    assert!(cmd.validate().is_err());
}
