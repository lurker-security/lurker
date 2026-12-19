//! The combined upstream APFS formatter uses an elevated VeraCrypt service.
//! The exFAT path can also request elevated device ownership on failed access.
//! Keep VeraCrypt on --filesystem=none and launch only the native formatter,
//! under the login account, on a verified fresh decrypted virtual disk.
use super::*;
use std::os::unix::fs::FileTypeExt;

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Formatter {
    Exfat,
    Apfs,
}

pub(super) fn select(crypto: VolumeType, fs: Option<CreateFilesystem>) -> Option<Formatter> {
    match (crypto, fs) {
        (VolumeType::Veracrypt, None | Some(CreateFilesystem::Exfat)) => Some(Formatter::Exfat),
        (VolumeType::Veracrypt, Some(CreateFilesystem::Apfs)) => Some(Formatter::Apfs),
        // FAT is formatted within upstream VeraCrypt without its service.
        _ => None,
    }
}

impl Formatter {
    pub(super) fn program(self) -> AppResult<PathBuf> {
        authority::require_login()?;
        let path = match self {
            Self::Exfat => "/sbin/newfs_exfat",
            Self::Apfs => "/sbin/newfs_apfs",
        };
        let program = crate::trusted_privileged_executable(Path::new(path))?;
        if !fs::metadata(&program).is_ok_and(|meta| meta.mode() & 0o6000 == 0) {
            return Err(AppError::new(
                "A login-user filesystem formatter is required.",
            ));
        }
        Ok(program)
    }

    fn arguments(self, raw: &Path) -> Vec<OsString> {
        let mut arguments = match self {
            Self::Exfat => args(&["-R"]),
            Self::Apfs => args(&[
                "-U",
                &crate::effective_uid().to_string(),
                "-G",
                &unsafe { libc::getegid() }.to_string(),
            ]),
        };
        arguments.push(raw.into());
        arguments
    }

    pub(super) fn initialize(self, opened: &OpenImage) -> AppResult<()> {
        let program = self.program()?;
        let raw = fresh_device(opened, &images()?, crate::effective_uid())?;
        let access = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&raw)
            .map_err(|e| AppError::io("Login user cannot format this virtual disk", e))?;
        let metadata = access
            .metadata()
            .map_err(|e| AppError::io("Inspect native format target", e))?;
        if !metadata.file_type().is_char_device()
            || fresh_device(opened, &images()?, crate::effective_uid())? != raw
            || !fs::symlink_metadata(&raw).is_ok_and(|m| {
                (m.dev(), m.ino(), m.rdev()) == (metadata.dev(), metadata.ino(), metadata.rdev())
            })
        {
            return Err(AppError::new(
                "The decrypted virtual disk changed before formatting.",
            ));
        }
        drop(access);
        checked(&program, &self.arguments(&raw), None)?;
        validate_native_device(&opened.path, &opened.device)
    }
}

fn fresh_device(opened: &OpenImage, attached: &[Image], uid: u32) -> AppResult<PathBuf> {
    let invalid =
        || AppError::new("Formatting requires one unmounted writable VeraCrypt virtual disk.");
    if opened.apple || !whole_device(&opened.device) || uid == 0 {
        return Err(invalid());
    }
    let mut matching = attached.iter().filter(|i| same_path(&i.path, &opened.path));
    let image = matching.next().ok_or_else(invalid)?;
    if matching.next().is_some()
        || image.encrypted
        || !image.writable
        || image.owner.is_some_and(|owner| owner != uid)
        || image.entities.len() != 1
        || image.entities[0].device != opened.device
        || image.entities[0].mountpoint.is_some()
        || cached_device_reused(attached, &opened.device, &opened.path)
    {
        return Err(invalid());
    }
    let name = opened
        .device
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    Ok(PathBuf::from(format!("/dev/r{name}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_creation_splits_only_external_native_formatters() {
        use CreateFilesystem::*;
        use VolumeType::Veracrypt;
        assert_eq!(select(Veracrypt, None), Some(Formatter::Exfat));
        assert_eq!(select(Veracrypt, Some(Exfat)), Some(Formatter::Exfat));
        assert_eq!(select(Veracrypt, Some(Apfs)), Some(Formatter::Apfs));
        assert_eq!(select(Veracrypt, Some(Fat32)), None);
        assert_eq!(select(VolumeType::Apple, Some(Exfat)), None);
        assert_eq!(select(VolumeType::Apple, Some(Apfs)), None);
        let raw = Path::new("/dev/rdisk42");
        assert_eq!(
            Formatter::Exfat.arguments(raw),
            args(&["-R", "/dev/rdisk42"])
        );
        assert_eq!(
            Formatter::Apfs.arguments(raw).last().unwrap(),
            raw.as_os_str()
        );
        assert!(Formatter::Exfat.program().is_ok());
        assert!(Formatter::Apfs.program().is_ok());
    }

    #[test]
    fn upstream_create_keeps_the_crypto_profile_without_combined_formatting() {
        for filesystem in [
            None,
            Some(CreateFilesystem::Exfat),
            Some(CreateFilesystem::Apfs),
        ] {
            let command = CreateCommand {
                privilege_mode: crate::PrivilegeMode::Unprivileged,
                target: "vault.hc".into(),
                peer_sources: Vec::new(),
                size_gb: Some("1".into()),
                force: false,
                source_kind: SourceKind::File,
                volume_type: VolumeType::Veracrypt,
                cipher: CreateCipher::Serpent,
                filesystem,
                passphrase: None,
                keyfile: None,
            };
            let args = create_args(&command, 1024).unwrap().unwrap();
            assert!(args.iter().any(|arg| arg == "--encryption=Serpent"));
            assert!(args.iter().any(|arg| arg == "--hash=SHA-512"));
            assert!(args.iter().any(|arg| arg == "--size=1024M"));
            let format: Vec<_> = args
                .iter()
                .filter_map(|arg| arg.to_str()?.strip_prefix("--filesystem="))
                .collect();
            assert_eq!(format, ["none"]);
        }
    }

    #[test]
    fn formatter_refuses_foreign_mounted_or_ambiguous_devices() {
        let opened = OpenImage {
            path: "/private/tmp/test/volume.dmg".into(),
            device: "/dev/disk42".into(),
            apple: false,
        };
        let mut attached = vec![Image {
            path: opened.path.clone(),
            encrypted: false,
            entities: vec![Entity {
                device: opened.device.clone(),
                ..Entity::default()
            }],
            writable: true,
            owner: Some(501),
        }];
        assert_eq!(
            fresh_device(&opened, &attached, 501).unwrap(),
            Path::new("/dev/rdisk42")
        );
        assert!(fresh_device(&opened, &attached, 502).is_err());
        attached[0].writable = false;
        assert!(fresh_device(&opened, &attached, 501).is_err());
        attached[0].writable = true;
        attached[0].entities[0].mountpoint = Some("/tmp/example".into());
        assert!(fresh_device(&opened, &attached, 501).is_err());
        attached[0].entities[0].mountpoint = None;
        attached[0].entities.push(Entity::default());
        assert!(fresh_device(&opened, &attached, 501).is_err());
        attached[0].entities.pop();
        attached[0].path = "/private/tmp/other.dmg".into();
        assert!(fresh_device(&opened, &attached, 501).is_err());
    }
}
