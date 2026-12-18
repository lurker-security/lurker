use super::{method_name, on_platform, Action::*, Request, Secrets};
use crate::{AppError, AppResult, VolumeType};

impl Request {
    pub fn needs_confirmation(&self) -> bool {
        matches!(
            self.action,
            MetadataRestore
                | MetadataRepair
                | Convert
                | EnableEncryption
                | DisableEncryption
                | ReplaceEncryption
                | Suspend
                | Resize
                | RemoveKey
                | Scramble
                | Shred
        ) || self.has("force")
    }
    pub fn native_authorization(&self, kind: VolumeType) -> bool {
        if kind == VolumeType::Auto && !cfg!(any(target_os = "linux", target_os = "macos")) {
            return self.native_authorization(VolumeType::default_create());
        }
        if cfg!(target_os = "macos") {
            return false;
        }
        match kind {
            VolumeType::Luks | VolumeType::Luks1 | VolumeType::Auto => {
                matches!(
                    self.action,
                    Suspend
                        | Resume
                        | Resize
                        | EnableEncryption
                        | DisableEncryption
                        | ReplaceEncryption
                ) || self.paths.first().is_some_and(|p| !p.is_file())
            }
            VolumeType::Veracrypt => {
                self.paths.first().is_some_and(|p| !p.is_file())
                    && self.action == TestKey
                    && cfg!(target_os = "linux")
            }
            VolumeType::Pefs | VolumeType::Geli | VolumeType::Softraid | VolumeType::Raid1c => true,
            VolumeType::Cryfs => cfg!(target_os = "openbsd") && self.action == Convert,
            VolumeType::Cgd => {
                matches!(self.action, ChangeKey | MetadataRestore)
                    || self.paths.first().is_some_and(|p| !p.is_file())
            }
            _ => false,
        }
    }
    pub fn run_native(&self, mut kind: VolumeType, secrets: &Secrets) -> AppResult<String> {
        if self.paths.is_empty() {
            return Err(AppError::new("Supply a source."));
        }
        if self.needs_confirmation() && !secrets.confirmed {
            return Err(AppError::new("Confirm the target and operation first."));
        }
        if kind == VolumeType::Auto {
            kind = if self.has("format") {
                VolumeType::Apple
            } else if cfg!(target_os = "linux") && matches!(self.action, Suspend | Resume | Resize)
            {
                VolumeType::Auto
            } else if cfg!(target_os = "linux") && !self.has("header") && self.action != Convert {
                super::route::luks_header(&self.paths[0]).ok_or_else(|| {
                    AppError::new("Unidentified source. Choose the encryption method explicitly.")
                })?
            } else if cfg!(target_os = "linux") && self.has("header") {
                VolumeType::Luks
            } else {
                VolumeType::default_create()
            };
        }
        if kind != VolumeType::Auto
            && (!on_platform(method_name(kind), std::env::consts::OS)
                || !self.action.spec().supports(method_name(kind)))
        {
            return Err(AppError::new("Select a supported method for this action."));
        }
        if (kind.is_directory() || matches!(kind, VolumeType::Raid1c | VolumeType::Cgd))
            && (matches!(self.action, MetadataDump | MetadataBackup | MetadataRestore)
                || self.has("backup"))
        {
            return self.metadata(kind);
        }
        #[cfg(target_os = "netbsd")]
        if kind == VolumeType::Cgd && self.action == ChangeKey {
            self.only("method")?;
            return crate::bsd::cgd_change_password(
                &self.paths[0]
                    .canonicalize()
                    .map_err(super::common::io_error)?,
                secrets,
            );
        }
        if kind.is_directory() && kind != VolumeType::Pefs {
            return crate::folder::maintain(self, kind, secrets);
        }
        #[cfg(target_os = "openbsd")]
        if matches!(kind, VolumeType::Softraid | VolumeType::Raid1c) && self.action == ChangeKey {
            self.only("method")?;
            return crate::bsd::softraid_password(kind, &self.paths[0], secrets);
        }
        if matches!(kind, VolumeType::Apple | VolumeType::Apfs) {
            return self.apple(kind, secrets);
        }
        #[cfg(target_os = "freebsd")]
        if kind == VolumeType::Geli {
            return crate::bsd::geli_maintenance(self, secrets);
        }
        #[cfg(target_os = "freebsd")]
        if kind == VolumeType::Pefs && self.action == TestKey {
            return self.pefs_test(secrets);
        }
        #[cfg(target_os = "linux")]
        if matches!(
            kind,
            VolumeType::Luks | VolumeType::Luks1 | VolumeType::Auto
        ) || (kind == VolumeType::Veracrypt && self.action == TestKey)
        {
            return self.luks(kind, secrets);
        }
        if kind == VolumeType::Veracrypt {
            return self.veracrypt(secrets);
        }
        Err(AppError::new(format!(
            "{} is unavailable for {} on this host.",
            self.action.spec().name,
            method_name(kind)
        )))
    }
}
