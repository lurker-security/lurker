//! Continue the already-authenticated, unmounted hdiutil attachment. No
//! credential or encrypted file is an input to this part of the operation.
use super::*;
use std::ffi::CStr;

#[derive(Deserialize)]
struct Info {
    #[serde(rename = "DeviceNode")]
    device: PathBuf,
    #[serde(rename = "FilesystemType")]
    filesystem: Option<String>,
    #[serde(rename = "MountPoint")]
    mountpoint: Option<PathBuf>,
}

fn info(device: &Path) -> AppResult<Info> {
    let output = checked(
        Path::new(DISKUTIL),
        &["info".into(), "-plist".into(), device.into()],
        None,
    )?;
    let info: Info = decode(&output.stdout)?;
    if info.device != device {
        return Err(AppError::new("Unexpected virtual filesystem device."));
    }
    Ok(info)
}

fn eligible(info: &Info, apfs: bool) -> AppResult<bool> {
    if info
        .mountpoint
        .as_deref()
        .is_some_and(|p| !p.as_os_str().is_empty())
    {
        return Err(AppError::new(
            "The decrypted filesystem is already mounted.",
        ));
    }
    Ok(matches!(
        (info.filesystem.as_deref(), apfs),
        (Some("msdos" | "exfat"), false) | (Some("apfs"), true)
    ))
}

fn validate_mount(target: &Path, expected: &Info, readonly: bool) -> AppResult<()> {
    let target = CString::new(target.as_os_str().as_bytes())
        .map_err(|_| AppError::new("Invalid mount point."))?;
    let mut status = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: target is a valid C string and the output has native statfs size.
    if unsafe { libc::statfs(target.as_ptr(), status.as_mut_ptr()) } != 0 {
        return Err(AppError::io(
            "Check native mount",
            std::io::Error::last_os_error(),
        ));
    }
    // SAFETY: statfs succeeded and initialized both terminated native paths.
    let status = unsafe { status.assume_init() };
    let source = unsafe { CStr::from_ptr(status.f_mntfromname.as_ptr()) };
    let path = unsafe { CStr::from_ptr(status.f_mntonname.as_ptr()) };
    let flags = (libc::MNT_NOSUID | libc::MNT_NODEV) as u32;
    if source.to_bytes() != expected.device.as_os_str().as_bytes()
        || path != target.as_c_str()
        || status.f_flags & flags != flags
        || (status.f_flags & libc::MNT_RDONLY as u32 != 0) != readonly
        || info(&expected.device)?.filesystem != expected.filesystem
    {
        return Err(AppError::new(
            "The native filesystem did not honor the requested mount policy.",
        ));
    }
    Ok(())
}

pub(super) fn prepare_target(target: &Path) -> AppResult<()> {
    if !target.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(target)
            .map_err(|e| AppError::io("Create native mount point", e))?;
    }
    if !fs::symlink_metadata(target).is_ok_and(|m| m.is_dir() && m.uid() == crate::effective_uid())
        || !fs::read_dir(target).is_ok_and(|mut entries| entries.next().is_none())
        || mount_identity(target)?.is_some()
    {
        return Err(AppError::new(
            "Mount point must be an empty login-user directory.",
        ));
    }
    Ok(())
}

pub(super) fn mount(image: &OpenImage, target: &Path, readonly: bool) -> AppResult<bool> {
    validate_native_device(&image.path, &image.device)?;
    let direct = info(&image.device)?;
    let (selected, is_apfs) = if eligible(&direct, false)? {
        (direct, false)
    } else if let Some(volume) = apfs::veracrypt_volume(&image.device)? {
        let volume = info(&volume)?;
        if !eligible(&volume, true)? {
            return Err(AppError::new("Unrecognized APFS volume."));
        }
        (volume, true)
    } else {
        return Ok(false);
    };
    prepare_target(target)?;
    validate_native_device(&image.path, &image.device)?;
    if is_apfs && apfs::veracrypt_volume(&image.device)?.as_ref() != Some(&selected.device) {
        return Err(AppError::new("The APFS store changed before mount."));
    }
    mount_selected(&selected, target, readonly, is_apfs)?;
    Ok(true)
}

fn mount_selected(selected: &Info, target: &Path, readonly: bool, owners: bool) -> AppResult<()> {
    let mut arguments = args(&["mount"]);
    if readonly {
        arguments.push("readOnly".into());
    }
    let options = if owners {
        "owners,nosuid,nodev"
    } else {
        "nosuid,nodev"
    };
    arguments.extend(args(&["nobrowse", "-mountOptions", options, "-mountPoint"]));
    arguments.push(target.into());
    arguments.push(selected.device.clone().into_os_string());
    checked(Path::new(DISKUTIL), &arguments, None)?;
    validate_mount(target, selected, readonly)
}

// A manually mounted VeraCrypt device can have no mount directory in the
// engine listing. Inspect its native filesystem, including an inner APFS volume.
pub(super) fn observe(volume: &mut Volume) -> AppResult<()> {
    let [device] = volume.devices.as_slice() else { return Ok(()) };
    if !device.starts_with("/dev") || !device.exists() {
        return Ok(());
    }
    let Ok(mut disk) = info(device) else { return Ok(()) };
    if disk.filesystem.is_none() {
        if let Some(inner) = apfs::veracrypt_volume(device)? {
            disk = info(&inner)?;
        }
    }
    if disk.filesystem.is_some() {
        volume.mountpoint = disk.mountpoint.filter(|p| !p.as_os_str().is_empty());
        volume.filesystem = disk.filesystem;
    }
    Ok(())
}

pub(super) fn change(volume: &Volume, target: Option<&Path>) -> AppResult<bool> {
    let mut devices = volume.devices.clone();
    if !volume.source.starts_with("/dev") || volume.kind == VolumeType::Veracrypt {
        for device in &volume.devices {
            if let Some(inner) = apfs::veracrypt_volume(device)? {
                if !devices.contains(&inner) { devices.push(inner); }
            }
        }
    }
    let mut candidates = Vec::new();
    for device in &devices {
        let disk = info(device)?;
        if matches!(disk.filesystem.as_deref(), Some("apfs" | "exfat" | "msdos")) {
            candidates.push(disk);
        }
    }
    if candidates.is_empty() { return Ok(false); }
    let [disk] = candidates.as_slice() else {
        return Err(AppError::new("Expected one native filesystem on this attachment."));
    };
    let current = disk.mountpoint.as_deref().filter(|p| !p.as_os_str().is_empty());
    if current != volume.mountpoint.as_deref() {
        return Err(AppError::new("Native mount changed. Refresh sessions."));
    }
    match (target, current) {
        (Some(path), None) => {
            prepare_target(path)?;
            // Keep macOS ownership defaults for portable encrypted APFS devices.
            let owners = disk.filesystem.as_deref() == Some("apfs")
                && !(volume.kind == VolumeType::Apple && volume.source.starts_with("/dev"));
            mount_selected(disk, path, volume.readonly, owners)?;
        }
        (None, Some(_)) => {
            checked(Path::new(DISKUTIL), &["unmount".into(), disk.device.clone().into()], None)?;
        }
        _ => return Err(AppError::new("Native session changed. Refresh sessions.")),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_an_unmounted_native_filesystem_can_continue() {
        let mut disk = Info {
            device: "/dev/disk42".into(),
            filesystem: None,
            mountpoint: None,
        };
        for fs in ["ntfs", "hfs", "zfs", "btrfs", ""] {
            disk.filesystem = Some(fs.into());
            assert!(!eligible(&disk, false).unwrap());
        }
        for fs in ["exfat", "msdos"] {
            disk.filesystem = Some(fs.into());
            assert!(eligible(&disk, false).unwrap());
            assert!(!eligible(&disk, true).unwrap());
        }
        disk.filesystem = Some("apfs".into());
        assert!(!eligible(&disk, false).unwrap());
        assert!(eligible(&disk, true).unwrap());
        disk.mountpoint = Some("/private/other".into());
        assert!(eligible(&disk, true).is_err());
    }
}
