//! Backend state and optional tracking have independent roots.
use crate::{effective_uid, AppError, AppResult};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub(crate) fn private(path: &Path) -> bool {
    path.is_absolute()
        && fs::symlink_metadata(path)
            .is_ok_and(|m| m.is_dir() && m.uid() == effective_uid() && m.mode() & 0o7777 == 0o700)
}

fn create_directory(path: &Path) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => Err(e),
        _ => Ok(()),
    }
}

fn ensure(path: PathBuf) -> io::Result<PathBuf> {
    create_directory(&path)?;
    if !private(&path) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(path)
}

fn directory(path: PathBuf, create: bool) -> io::Result<PathBuf> {
    if create {
        ensure(path)
    } else if private(&path) {
        Ok(path)
    } else {
        Err(io::ErrorKind::NotFound.into())
    }
}

fn checked_parent(home: &Path) -> io::Result<PathBuf> {
    if !home.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let m = fs::symlink_metadata(home)?;
    if !m.is_dir() || m.uid() != effective_uid() || m.mode() & 0o022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    home.canonicalize()
}

/// The desktop can use an isolated HOME for preferences. Reading a setting
/// never creates the parent. Other applications can share an existing .config.
pub fn preferences_directory(home: &Path, create: bool) -> io::Result<PathBuf> {
    let parent = checked_parent(home)?.join(".config");
    if create {
        create_directory(&parent)?;
    }
    directory(checked_parent(&parent)?.join("lurker"), create)
}

fn user_path(home: &Path, leaf: &str, create: bool) -> io::Result<PathBuf> {
    let base = directory(checked_parent(home)?.join(".lurker"), create)?;
    directory(base.join(leaf), create)
}

// A private HOME for a subprocess must not hide a live mount or select a
// different session list after sudo, doas or a desktop authorization request.
fn home() -> io::Result<PathBuf> {
    crate::new_filesystem::account_home().map_err(io::Error::other)
}

fn root_runtime() -> AppResult<PathBuf> {
    let base = Path::new(if cfg!(target_os = "linux") {
        "/run"
    } else if cfg!(target_os = "macos") {
        "/private/var/run"
    } else {
        "/var/run"
    });
    crate::trust::trusted_runtime_directory(base)?;
    ensure(base.join("lurker-run"))
        .and_then(|parent| ensure(parent.join("0")))
        .map_err(|e| AppError::io("Prepare root runtime", e))
}

#[cfg(test)]
#[path = "../../test_scratch.rs"]
mod test_scratch;

#[cfg(test)]
pub fn temporary_directory() -> io::Result<PathBuf> {
    test_scratch::directory(effective_uid())
}

/// Private scratch space for installed commands.
#[cfg(not(test))]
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

pub(crate) fn tracking(create: bool) -> io::Result<PathBuf> {
    user_path(&home()?, "session", create)
}

pub fn runtime() -> AppResult<PathBuf> {
    let path = if effective_uid() == 0 {
        root_runtime()?
    } else {
        home()
            .and_then(|home| user_path(&home, "run", true))
            .map_err(|e| AppError::io("Prepare private runtime", e))?
    };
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

// A damaged boot ID must not turn the current boot into a stale one.
fn marker_bytes(identity: &[u8]) -> Vec<u8> {
    let mut bytes = crate::sha256::hex_digest(identity).into_bytes();
    bytes.extend_from_slice(identity);
    bytes
}

fn read_marker(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != effective_uid()
        || meta.mode() & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut bytes = Vec::new();
    file.take(129).read_to_end(&mut bytes)?;
    if !(65..=128).contains(&bytes.len()) || marker_bytes(&bytes[64..]) != bytes {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes.split_off(64))
}

fn check_boot(path: &Path) -> AppResult<()> {
    let identity = boot().map_err(|e| AppError::io("Read kernel boot identity", e))?;
    if identity.is_empty() || identity.len() > 64 {
        return Err(AppError::new("Invalid kernel boot identity."));
    }
    let marker = path.join(".boot");
    if read_marker(&marker).ok().as_ref() == Some(&identity) {
        return Ok(());
    }
    let lock = File::open(path).map_err(|e| AppError::io("Open runtime", e))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(AppError::io("Lock runtime", io::Error::last_os_error()));
    }
    match read_marker(&marker) {
        Ok(old) if old == identity => return Ok(()),
        Ok(old) if old.len() == identity.len() => {
            // Check the whole tree before removing a single journal.
            verify_unmounted(path)?;
            discard_old(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        _ => return Err(AppError::new("Cannot verify runtime boot identity.")),
    }
    let mut file =
        tempfile::NamedTempFile::new_in(path).map_err(|e| AppError::io("Create boot marker", e))?;
    file.write_all(&marker_bytes(&identity))
        .and_then(|_| file.persist(marker).map(|_| ()).map_err(|e| e.error))
        .map_err(|e| AppError::io("Record kernel boot identity", e))
}

fn verify_unmounted(path: &Path) -> AppResult<()> {
    if crate::folder::mount_identity(path)?.is_some() {
        return Err(AppError::new("A mount occupies the old runtime directory."));
    }
    let fail = |e| AppError::io("Inspect previous boot runtime", e);
    for entry in fs::read_dir(path).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        if entry.file_type().map_err(fail)?.is_dir() {
            verify_unmounted(&entry.path())?;
        }
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn source_scratch_is_private_and_outside_product_storage() {
        let path = temporary_directory().unwrap();
        assert!(private(&path));
        assert!(!path.starts_with("/tmp/lurker"));
        assert!(!path.starts_with("/private/tmp/lurker"));
        let fixture = temporary_fixture().unwrap();
        assert_eq!(fixture.path().parent(), Some(path.as_path()));
        if effective_uid() == 0 {
            assert!(path.ends_with("protected/tmp"));
        }
    }

    #[test]
    fn user_state_is_private_lazy_and_independent() {
        let home = crate::temporary_fixture().unwrap();
        let home = home.path();
        assert!(user_path(home, "session", false).is_err());
        assert!(!home.join(".lurker").exists());
        let run = user_path(home, "run", true).unwrap();
        assert_eq!(run, home.canonicalize().unwrap().join(".lurker/run"));
        assert!(!home.join(".lurker/session").exists());
        let sessions = user_path(home, "session", true).unwrap();
        for dir in [run.parent().unwrap(), &run, &sessions] {
            assert!(private(dir));
        }
        check_boot(&run).unwrap();
        fs::write(run.join("journal"), "active").unwrap();
        fs::remove_dir(&sessions).unwrap();
        check_boot(&run).unwrap();
        assert!(run.join("journal").exists());
        assert!(!sessions.exists());
    }

    #[test]
    fn preferences_are_lazy_and_do_not_follow_config_links() {
        let home = temporary_fixture().unwrap();
        let home = home.path();
        assert!(preferences_directory(home, false).is_err());
        let config = home.join(".config");
        assert!(!config.exists());
        let other = temporary_fixture().unwrap();
        symlink(other.path(), &config).unwrap();
        assert!(preferences_directory(home, true).is_err());
        assert!(!other.path().join("lurker").exists());
        fs::remove_file(&config).unwrap();
        fs::create_dir(&config).unwrap();
        fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = preferences_directory(home, true).unwrap();
        assert!(private(&dir));
        assert_eq!(preferences_directory(home, false).unwrap(), dir);
        assert!(!home.join(".lurker").exists());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(preferences_directory(home, true).is_err());
    }

    #[test]
    fn invalid_user_roots_and_links_never_redirect_state() {
        let home = crate::temporary_fixture().unwrap();
        let other = crate::temporary_fixture().unwrap();
        let base = home.path().join(".lurker");
        assert!(user_path(Path::new("relative"), "run", true).is_err());
        symlink(other.path(), &base).unwrap();
        assert!(user_path(home.path(), "run", true).is_err());
        assert!(!other.path().join("run").exists());
        fs::remove_file(&base).unwrap();
        fs::create_dir(&base).unwrap();
        fs::set_permissions(&base, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(user_path(home.path(), "session", true).is_err());
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        for name in ["run", "session"] {
            symlink(other.path(), base.join(name)).unwrap();
            assert!(user_path(home.path(), name, true).is_err());
            assert!(user_path(home.path(), name, false).is_err());
        }
    }

    #[test]
    fn boot_cleanup_rejects_unverified_marker_and_preserves_sessions() {
        let home = crate::temporary_fixture().unwrap();
        let run = user_path(home.path(), "run", true).unwrap();
        let session = user_path(home.path(), "session", true).unwrap();
        let marker = run.join(".boot");
        let journal = run.join("journal");
        fs::write(&journal, "keep").unwrap();
        fs::write(session.join("record"), "keep").unwrap();
        symlink(session.join("record"), &marker).unwrap();
        assert!(check_boot(&run).is_err());
        assert!(journal.exists());
        fs::remove_file(&marker).unwrap();
        check_boot(&run).unwrap();
        let mut old = boot().unwrap();
        old[0] ^= 1;
        let mut damaged = fs::read(&marker).unwrap();
        damaged[64] ^= 1;
        fs::write(&marker, damaged).unwrap();
        assert!(check_boot(&run).is_err());
        assert!(journal.exists());
        fs::write(&marker, marker_bytes(&old)).unwrap();
        check_boot(&run).unwrap();
        assert!(!journal.exists());
        assert!(session.join("record").exists());
        assert_eq!(read_marker(&marker).unwrap(), boot().unwrap());
    }
}
