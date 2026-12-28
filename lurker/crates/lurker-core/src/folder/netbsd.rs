//! Check packaged ReFUSE and NetBSD's user-mount policy before changing a vault.
use crate::{AppError, AppResult};
use std::io;

#[cfg(target_os = "netbsd")]
pub(super) fn require_fuse_access() -> AppResult<()> {
    crate::bsd::netbsd_access::require_cryfs_refuse()?;
    check_permissions(user_mounts_enabled(), puffs_access())
}

#[cfg(target_os = "netbsd")]
fn user_mounts_enabled() -> io::Result<bool> {
    let mut enabled: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&enabled);
    let result = unsafe {
        libc::sysctlbyname(
            c"vfs.generic.usermount".as_ptr(),
            (&mut enabled as *mut libc::c_int).cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    if length != std::mem::size_of_val(&enabled) {
        return Err(io::Error::other("unexpected sysctl value size"));
    }
    Ok(enabled != 0)
}

#[cfg(target_os = "netbsd")]
fn puffs_access() -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let metadata = std::fs::metadata("/dev/puffs")?;
    if !metadata.file_type().is_char_device() {
        return Err(io::Error::other("expected a character device"));
    }
    if unsafe { libc::access(c"/dev/puffs".as_ptr(), libc::R_OK | libc::W_OK) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn check_permissions(usermount: io::Result<bool>, device: io::Result<()>) -> AppResult<()> {
    let mut steps = Vec::new();
    match usermount {
        Ok(true) => {}
        Ok(false) => steps.push("Enable user mounts (vfs.generic.usermount=1).".to_owned()),
        Err(e) => steps.push(format!(
            "Check vfs.generic.usermount. Lurker could not read it ({e})."
        )),
    }
    match device {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::PermissionDenied => steps.push(
            "Grant your account read and write access to /dev/puffs via a restricted group. \
             Sign out and back in after a group change."
                .to_owned(),
        ),
        Err(e) => steps.push(format!(
            "Check /dev/puffs and its target /dev/putter ({e})."
        )),
    }
    if steps.is_empty() {
        return Ok(());
    }
    Err(AppError::new(format!(
        "Ask your administrator to check NetBSD CryFS access.\n- {}",
        steps.join("\n- ")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_only_the_missing_permissions_together() {
        for (enabled, access) in [(true, true), (true, false), (false, true), (false, false)] {
            let device = access
                .then_some(())
                .ok_or_else(|| io::ErrorKind::PermissionDenied.into());
            let result = check_permissions(Ok(enabled), device);
            if enabled && access {
                result.unwrap();
                continue;
            }
            let message = result.unwrap_err().message;
            assert!(message.contains("administrator"));
            assert_eq!(message.contains("vfs.generic.usermount=1"), !enabled);
            assert_eq!(
                message.contains("read and write access to /dev/puffs"),
                !access
            );
        }
    }

    #[test]
    fn inspection_errors_do_not_request_permission_changes() {
        let message = check_permissions(
            Err(io::Error::other("sysctl failed")),
            Err(io::ErrorKind::NotFound.into()),
        )
        .unwrap_err()
        .message;
        assert!(message.contains("sysctl failed"));
        assert!(message.contains("/dev/puffs"));
        assert!(!message.contains("Enable"));
        assert!(!message.contains("Grant"));
    }
}
