//! Backend state and optional tracking have independent roots.
use crate::{effective_uid, AppError, AppResult};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

pub(crate) fn private(path: &Path) -> bool {
    path.is_absolute()
        && fs::symlink_metadata(path)
            .is_ok_and(|m| m.is_dir() && m.uid() == effective_uid() && m.mode() & 0o777 == 0o700)
}

fn ensure(path: PathBuf) -> io::Result<PathBuf> {
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    if !private(&path) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

#[cfg(not(target_os = "macos"))]
fn root(name: &str) -> io::Result<PathBuf> {
    let uid = effective_uid();
    let system = Path::new(if cfg!(target_os = "linux") {
        "/run"
    } else {
        "/var/run"
    })
    .join(name);
    if let Ok(m) = fs::symlink_metadata(&system) {
        if !m.is_dir() || m.uid() != 0 || m.mode() & 0o1777 != 0o1777 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        return Ok(system.join(uid.to_string()));
    }
    if uid != 0 {
        if let Some(base) = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| private(p))
        {
            return Ok(base.join(name));
        }
    }
    Ok(temporary_directory()?.join(name))
}

/// Private scratch space for temporary mounts, snapshots and fixtures.
pub fn temporary_directory() -> io::Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let uid = effective_uid();
    let tmp = Path::new(if cfg!(target_os = "macos") {
        "/private/tmp/lurker"
    } else {
        "/tmp/lurker"
    });
    match fs::DirBuilder::new().mode(0o700).create(tmp) {
        Ok(()) => fs::set_permissions(tmp, fs::Permissions::from_mode(0o1777))?,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(e),
    }
    let m = fs::symlink_metadata(tmp)?;
    if !m.is_dir() || (m.uid() != 0 && m.uid() != uid) || m.mode() & 0o1000 == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    ensure(tmp.join(uid.to_string()))
}

pub fn temporary_fixture() -> io::Result<tempfile::TempDir> {
    tempfile::tempdir_in(temporary_directory()?)
}

#[cfg(target_os = "macos")]
fn root(name: &str) -> io::Result<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let key = if name == "lurker-run" {
        libc::_CS_DARWIN_USER_CACHE_DIR
    } else {
        libc::_CS_DARWIN_USER_TEMP_DIR
    };
    let mut bytes = vec![0; libc::PATH_MAX as usize];
    let n = unsafe { libc::confstr(key, bytes.as_mut_ptr().cast(), bytes.len()) };
    if n == 0 || n > bytes.len() {
        return Err(io::Error::last_os_error());
    }
    bytes.truncate(n - 1);
    Ok(PathBuf::from(std::ffi::OsString::from_vec(bytes)).join(name))
}

pub(crate) fn tracking(create: bool) -> io::Result<PathBuf> {
    let path = root("lurker-session")?;
    if create {
        ensure(path)
    } else if private(&path) {
        Ok(path)
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

pub(crate) fn runtime() -> AppResult<PathBuf> {
    let path = root("lurker-run")
        .and_then(ensure)
        .map_err(|e| AppError::io("Prepare private runtime", e))?;
    check_boot(&path)?;
    Ok(path)
}

#[cfg(target_os = "linux")]
fn boot() -> io::Result<Vec<u8>> {
    fs::read("/proc/sys/kernel/random/boot_id")
}

#[cfg(not(target_os = "linux"))]
fn boot() -> io::Result<Vec<u8>> {
    let mut bytes = [0u8; 64];
    let mut n = bytes.len();
    #[cfg(any(target_os = "macos", target_os = "freebsd"))]
    let result = unsafe {
        let key = if cfg!(target_os = "macos") {
            c"kern.bootsessionuuid"
        } else {
            c"kern.boot_id"
        };
        libc::sysctlbyname(
            key.as_ptr(),
            bytes.as_mut_ptr().cast(),
            &mut n,
            std::ptr::null_mut(),
            0,
        )
    };
    #[cfg(not(any(target_os = "macos", target_os = "freebsd")))]
    let result = unsafe {
        let mut mib = [libc::CTL_KERN, libc::KERN_BOOTTIME];
        libc::sysctl(
            mib.as_mut_ptr(),
            2,
            bytes.as_mut_ptr().cast(),
            &mut n,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(bytes[..n].to_vec())
}

fn check_boot(path: &Path) -> AppResult<()> {
    let identity = boot().map_err(|e| AppError::io("Read kernel boot identity", e))?;
    let marker = path.join(".boot");
    if fs::read(&marker).ok().as_ref() == Some(&identity) {
        return Ok(());
    }
    let lock = File::open(path).map_err(|e| AppError::io("Open runtime", e))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(AppError::io("Lock runtime", io::Error::last_os_error()));
    }
    match fs::read(&marker) {
        Ok(old) if old == identity => return Ok(()),
        Ok(old) if old.len() == identity.len() => discard_old(path)?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(AppError::new("Cannot verify runtime boot identity.")),
    }
    let mut file =
        tempfile::NamedTempFile::new_in(path).map_err(|e| AppError::io("Create boot marker", e))?;
    file.write_all(&identity)
        .and_then(|_| file.persist(marker).map(|_| ()).map_err(|e| e.error))
        .map_err(|e| AppError::io("Record kernel boot identity", e))
}

fn discard_old(path: &Path) -> AppResult<()> {
    let fail = |e| AppError::io("Discard previous boot runtime", e);
    for entry in fs::read_dir(path).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let child = entry.path();
        if entry.file_type().map_err(fail)?.is_dir() {
            if crate::folder::mount_identity(&child)?.is_some() {
                return Err(AppError::new("A mount occupies the old runtime directory."));
            }
            discard_old(&child)?;
            fs::remove_dir(child).map_err(fail)?;
        } else if entry.file_name() != ".boot" {
            fs::remove_file(child).map_err(fail)?;
        }
    }
    Ok(())
}
