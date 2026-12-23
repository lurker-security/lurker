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
        match (self.mountpoint.is_some(), self.suspended) {
            (true, true) => "Mounted (Suspended)",
            (false, true) => "Opened (Suspended)",
            (true, false) => "Mounted",
            (false, false) => "Opened",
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
                Some("diskutil" | "hdiutil") => VolumeType::Apple,
                Some("veracrypt-macfuse") => VolumeType::Veracrypt,
                _ => VolumeType::Auto,
            });
        UnmountCommand {
            target,
            volume_type,
            privilege_mode: self.privilege_mode,
            scope: Default::default(),
            assert_file_vault: false,
            force: false,
            tag: None,
        }
    }
}

impl UnmountCommand {
    pub(crate) fn mounted_session(&self, volumes: Vec<ActiveVolume>) -> AppResult<ActiveVolume> {
        #[cfg(target_os = "linux")]
        let mapper = self.tag.as_deref().map(crate::linux::mapper_name_for_tag).transpose()?;
        #[cfg(not(target_os = "linux"))]
        let mapper: Option<String> = None;
        let mut matches = volumes.into_iter().filter(|v| {
            v.mountpoint.is_some()
                && crate::actions::matches_session(v, &self.target)
                && (self.volume_type == VolumeType::Auto
                    || crate::actions::method_name(self.volume_type) == v.method)
                && mapper.as_ref().is_none_or(|name| name == &v.mapper_name)
        });
        let row = matches.next().ok_or_else(|| AppError::new("No matching mounted session."))?;
        if matches.next().is_some() {
            return Err(AppError::new("Ambiguous target. Select a single mountpoint."));
        }
        if self.scope == crate::CloseScope::Vault && row.directory_method().is_some() {
            return Err(AppError::new("Use unmount for an encrypted directory."));
        }
        if row.privilege_mode != self.privilege_mode
            || (self.assert_file_vault && !row.source().is_file())
        {
            return Err(AppError::new("Mode does not match the mounted vault."));
        }
        Ok(row)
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
            return crate::run_storage(CommandAction::Unmount(close), output);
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
        crate::macos::change_session(row, destination)?;
        output.success(if destination.is_some() {
            "Vault mounted."
        } else if row.backend.as_deref() == Some("diskutil") {
            "APFS volume unmounted and locked."
        } else {
            "Filesystem unmounted. Vault remains open."
        });
        Ok(())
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
    assert!(cmd.session.directory_method().is_some());
    assert!(cmd.validate().is_err());
    cmd.operation = Close;
    cmd.validate().unwrap();
    cmd.session.privilege_mode = PrivilegeMode::Unknown;
    assert!(cmd.validate().is_err());
}
