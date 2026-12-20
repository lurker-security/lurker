//! Correlate a verbose VeraCrypt row to the running macFUSE process.
//! A source path or file owner alone cannot establish crypto authority.
use super::*;
use crate::PrivilegeMode;
use std::ffi::{CStr, OsStr};
use std::mem::{size_of, size_of_val, MaybeUninit};

// Darwin libproc.h and sys/proc_info.h. libc exposes the other libproc calls.
const PROC_UID_ONLY: u32 = 4;
const PROC_LISTPIDSPATH_EXCLUDE_EVTONLY: u32 = 2;
unsafe extern "C" {
    fn proc_listpidspath(
        kind: u32,
        uid: u32,
        path: *const libc::c_char,
        flags: u32,
        buffer: *mut libc::c_void,
        bytes: libc::c_int,
    ) -> libc::c_int;
}

fn login_process(pid: i32, uid: u32) -> Option<(u64, u64)> {
    if uid == 0 || pid <= 1 {
        return None;
    }
    let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: the buffer is exactly one proc_bsdinfo, read only on full return.
    let count = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if count != size {
        return None;
    }
    // SAFETY: proc_pidinfo filled the entire record.
    let info = unsafe { info.assume_init() };
    (info.pbi_pid == pid as u32
        && info.pbi_uid == uid
        && info.pbi_ruid == uid
        && info.pbi_svuid == uid
        && info.pbi_gid == info.pbi_rgid
        && info.pbi_gid == info.pbi_svgid
        && info.pbi_start_tvsec != 0)
        .then_some((info.pbi_start_tvsec, info.pbi_start_tvusec))
}

pub(super) fn require_login() -> AppResult<()> {
    login_process(std::process::id() as i32, crate::effective_uid())
        .map(|_| ())
        .ok_or_else(|| {
            AppError::new("macOS VeraCrypt file vaults require the login user without elevation.")
        })
}

fn holds_source(source: &CStr, uid: u32, program: &Path) -> Option<(i32, u64, u64)> {
    // Bound work and fail closed if there may be additional matches.
    let mut pids = [0i32; 64];
    let size = size_of_val(&pids);
    // SAFETY: path is NUL-terminated and buffer is a writable array of pid_t.
    let bytes = unsafe {
        proc_listpidspath(
            PROC_UID_ONLY,
            uid,
            source.as_ptr(),
            PROC_LISTPIDSPATH_EXCLUDE_EVTONLY,
            pids.as_mut_ptr().cast(),
            size as i32,
        )
    };
    let bytes = usize::try_from(bytes).ok()?;
    if bytes >= size || !bytes.is_multiple_of(size_of::<i32>()) {
        return None;
    }
    let mut selected = None;
    for &pid in &pids[..bytes / size_of::<i32>()] {
        let Some(birth) = login_process(pid, uid) else {
            continue;
        };
        let mut path = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: proc_pidpath writes at most the specified buffer length.
        let count = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if count <= 0 {
            continue;
        }
        let path = CStr::from_bytes_until_nul(&path).ok()?;
        if program != Path::new(OsStr::from_bytes(path.to_bytes())) {
            continue;
        }
        if selected.is_some() || login_process(pid, uid) != Some(birth) {
            return None;
        }
        selected = Some((pid, birth.0, birth.1));
    }
    selected
}

fn verified_file(source: &Path, engine: &Path) -> Option<()> {
    let uid = crate::effective_uid();
    let initial = fs::symlink_metadata(source).ok()?;
    if !initial.is_file() || !source.is_absolute() || uid == 0 {
        return None;
    }
    let engine = fs::canonicalize(engine).ok()?;
    let path = CString::new(source.as_os_str().as_bytes()).ok()?;
    let owner = holds_source(&path, uid, &engine)?;
    let current = fs::symlink_metadata(source).ok()?;
    if (initial.dev(), initial.ino()) != (current.dev(), current.ino())
        || holds_source(&path, uid, &engine)? != owner
    {
        return None;
    }
    Some(())
}

pub(super) fn mode(volume: &Volume) -> PrivilegeMode {
    if volume.kind != VolumeType::Veracrypt || volume.source.starts_with("/dev") {
        // Compatibility for other methods and the separate authorized device route.
        return PrivilegeMode::Privileged;
    }
    if veracrypt()
        .and_then(|engine| verified_file(&volume.source, &engine))
        .is_some()
    {
        PrivilegeMode::Unprivileged
    } else {
        PrivilegeMode::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_reference_requires_matching_executable_uid_and_inode() {
        let stage = Staging::new(&crate::temporary_directory().unwrap()).unwrap();
        let source = stage.0.join("private file");
        let alias = stage.0.join("same inode");
        let held = fs::File::create(&source).unwrap();
        let program = std::env::current_exe().unwrap();
        fs::hard_link(&source, &alias).unwrap();
        assert!(login_process(std::process::id() as i32, 0).is_none());
        assert!(verified_file(&source, Path::new("/bin/sh")).is_none());
        assert!(verified_file(&source, &program).is_some());
        assert!(verified_file(&alias, &program).is_some());
        fs::remove_file(&source).unwrap();
        fs::write(&source, b"new inode").unwrap();
        assert!(verified_file(&source, &program).is_none());
        drop(held);
        assert!(verified_file(&alias, &program).is_none());
    }

    #[test]
    fn listing_alone_does_not_attribute_external_or_device_sessions_to_the_user() {
        let volumes =
            parse_veracrypt_list("Volume: /tmp/missing.hc\nVolume: /dev/disk42s1\n").unwrap();
        assert_eq!(mode(&volumes[0]), PrivilegeMode::Unknown);
        assert_eq!(mode(&volumes[1]), PrivilegeMode::Privileged);
    }
}
