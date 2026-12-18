//! Read-only installation checks for the vault creation form. Never examine
//! the destination or prompt for privileges. Actual creation still runs the
//! backend's full checks, including size, geometry and authorization.
use crate::{CreateFilesystem as Fs, SourceKind, VolumeType};

impl Fs {
    /// Keep supported but unavailable formats in order with a short reason.
    /// Run off the UI thread: native capability checks may start helper tools.
    pub fn vault_choices(method: VolumeType, target: SourceKind) -> Vec<(Self, Option<String>)> {
        Self::vault_choices_for_mode(method, target, None)
    }

    pub fn vault_choices_for_mode(
        method: VolumeType,
        target: SourceKind,
        mode: Option<crate::PrivilegeMode>,
    ) -> Vec<(Self, Option<String>)> {
        #[cfg(not(target_os = "linux"))]
        let _ = mode;
        let formats = Self::for_vault(std::env::consts::OS, method, target);
        #[cfg(target_os = "linux")]
        let user = target == SourceKind::File
            && match mode {
                Some(m) => m == crate::PrivilegeMode::Unprivileged,
                None => {
                    method == VolumeType::Veracrypt
                        && crate::unprivileged_veracrypt_readiness().is_ok()
                }
            };
        formats
            .into_iter()
            .map(|fs| {
                #[cfg(target_os = "linux")]
                let reason = if user && matches!(method, VolumeType::Luks | VolumeType::Luks1)
                    && !crate::vault_modes::linux_user_luks_filesystem(method, fs)
                {
                    Some("This filesystem is unavailable for login-user LUKS vaults.".to_owned())
                } else if user && mode.is_some() && fs == Fs::Zfs {
                    Some(
                        "No qualified filesystem-only ZFS authorization for this login-user vault."
                            .to_owned(),
                    )
                } else {
                    linux_missing(fs, user && fs != Fs::Zfs)
                };
                #[cfg(target_os = "macos")]
                let reason = crate::macos::missing_prerequisite(fs);
                #[cfg(any(
                    target_os = "netbsd",
                    target_os = "freebsd",
                    target_os = "openbsd",
                    target_os = "dragonfly"
                ))]
                let reason = bsd_missing(fs);
                (fs, reason)
            })
            .collect()
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn linux_missing(fs: Fs, userspace: bool) -> Option<String> {
    use crate::system;
    let name = system::linux_formatter(Some(fs)).ok()?;
    if userspace {
        // The private filesystem helper supplies its own drivers.
        return crate::userspace::find_program(name)
            .err()
            .map(|_| format!("Missing {name}"));
    }
    let trusted = |name| {
        system::require_command(name)
            .and_then(|path| crate::trusted_privileged_executable(&path))
            .is_ok()
    };
    if !trusted(name) {
        return Some(format!("Requires {name}"));
    }
    let module = match fs {
        Fs::Ntfs => {
            return (system::linux_ntfs_mount_driver() == "ntfs-3g" && !trusted("ntfs-3g"))
                .then(|| "Requires a writable NTFS driver".into());
        }
        Fs::Zfs if crate::trusted_system_executable("zdb").is_err() => {
            return Some("Missing zdb".into())
        }
        Fs::Fat32 => "vfat",
        other => other.as_str(),
    };
    (!system::native_filesystem_available(module)).then(|| format!("Requires {module} driver"))
}

#[cfg(any(
    target_os = "netbsd",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly",
    test
))]
fn bsd_tools(os: &str, fs: Fs) -> &'static [&'static str] {
    use Fs::*;
    match (os, fs) {
        (_, Ufs1 | Ufs2) => &["/sbin/newfs"],
        (_, Fat32) => &["/sbin/newfs_msdos"],
        ("netbsd", Hammer2) => &["/usr/pkg/sbin/newfs_hammer2", "/usr/pkg/sbin/mount_hammer2"],
        ("dragonfly", Hammer2) => &["/sbin/newfs_hammer2"],
        ("netbsd", Zfs) => &[
            "/sbin/zpool",
            "/sbin/zfs",
            "/usr/sbin/zdb",
            "/sbin/mount_zfs",
        ],
        ("freebsd", Zfs) => &["/sbin/zpool", "/usr/sbin/zdb"],
        ("netbsd", Ntfs) => &["/usr/pkg/sbin/mkntfs", "/usr/pkg/bin/ntfs-3g"],
        ("netbsd", Exfat) => &[
            "/usr/pkg/sbin/mkexfatfs",
            "/usr/pkg/sbin/exfatfsck",
            "/usr/pkg/sbin/mount.exfat-fuse",
        ],
        ("openbsd" | "freebsd", Ntfs) => &["/usr/local/sbin/mkntfs", "/usr/local/bin/ntfs-3g"],
        ("openbsd", Exfat) => &[
            "/usr/local/sbin/mkexfatfs",
            "/usr/local/sbin/mount.exfat-fuse",
        ],
        ("freebsd", Exfat) => &["/usr/local/sbin/mkexfatfs", "/usr/local/sbin/mount.exfat"],
        ("freebsd", Ext4) => &["/usr/local/sbin/mkfs.ext4"],
        ("freebsd", Xfs) => &[
            "/usr/local/sbin/mkfs.xfs",
            "/usr/local/sbin/lklfuse-host-guardian",
        ],
        ("freebsd", Btrfs) => &[
            "/usr/local/sbin/mkntfs",
            "/usr/local/sbin/ntfs2btrfs",
            "/usr/local/sbin/lklfuse-host-guardian",
        ],
        _ => &[],
    }
}

#[cfg(any(
    target_os = "netbsd",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
fn bsd_missing(fs: Fs) -> Option<String> {
    for &path in bsd_tools(std::env::consts::OS, fs) {
        if crate::trusted_privileged_executable(std::path::Path::new(path)).is_err() {
            return Some(format!(
                "Requires {}",
                path.rsplit('/').next().unwrap_or(path)
            ));
        }
    }
    #[cfg(target_os = "netbsd")]
    if crate::bsd::check_cgd_filesystem(fs).is_err() {
        return Some(
            match fs {
                Fs::Hammer2 => "Load the matching HAMMER2 module",
                Fs::Ntfs => "Check perfuse and kern.sbmax",
                _ => "Check the ReFUSE provider",
            }
            .into(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use Fs::*;
    use SourceKind::{Block, File};
    use VolumeType::*;

    #[test]
    fn defaults_and_writable_choices_follow_destination() {
        let linux = &[Btrfs, Ext4, Xfs, Ntfs, Exfat, Fat32, Zfs];
        let cases: &[(&str, VolumeType, &[Fs])] = &[
            ("linux", Luks, linux),
            ("linux", Luks1, linux),
            ("linux", Veracrypt, linux),
            ("macos", Apple, &[Fs::Apfs, Exfat, Fat32, Ntfs, Zfs]),
            ("macos", VolumeType::Apfs, &[Fs::Apfs]),
            (
                "macos",
                Veracrypt,
                &[Exfat, Fs::Apfs, Fat32, Ntfs, Zfs, Btrfs, Xfs],
            ),
            (
                "netbsd",
                Cgd,
                &[Ufs2, Ufs1, Fat32, Ntfs, Exfat, Hammer2, Zfs],
            ),
            (
                "freebsd",
                Geli,
                &[Ufs2, Ufs1, Ext4, Btrfs, Xfs, Ntfs, Exfat, Zfs],
            ),
            ("openbsd", Softraid, &[Ufs2, Ufs1, Ntfs, Exfat]),
            ("dragonfly", Luks1, &[Ufs1, Hammer2]),
            ("dragonfly", Veracrypt, &[Hammer2, Ufs1, Fat32]),
        ];
        for &(os, method, expected) in cases {
            assert_eq!(Fs::for_vault(os, method, File), expected);
            if os != "macos" {
                assert_eq!(Fs::for_vault(os, method, Block), expected);
            }
            for &fs in expected {
                assert!(fs.require_stable(os).is_ok());
                if !matches!(os, "linux" | "macos") {
                    assert!(!bsd_tools(os, fs).is_empty());
                }
            }
        }
        assert_eq!(Fs::for_vault("macos", Veracrypt, Block), [Exfat]);
        assert_eq!(Fs::for_vault("macos", VolumeType::Apfs, Block), [Fs::Apfs]);
        assert!(Fs::for_vault("macos", Apple, Block).is_empty());
        assert!(Fs::for_vault("linux", Gocryptfs, SourceKind::Directory).is_empty());
        assert!(Fs::for_vault("netbsd", Veracrypt, File).is_empty());
        assert_eq!(
            Fs::for_vault("openbsd", Raid1c, File),
            Fs::for_vault("openbsd", Softraid, File)
        );
        for (os, method) in [("openbsd", Softraid), ("freebsd", Geli)] {
            assert_eq!(
                Fs::for_vault(os, method, File),
                Fs::for_vault(os, Veracrypt, File)
            );
        }
    }
}
