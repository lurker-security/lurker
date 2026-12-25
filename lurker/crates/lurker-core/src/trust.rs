//! One trust boundary for executables launched through administrator elevation.
use crate::{AppError, AppResult};
use std::fs;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
use std::fs::OpenOptions;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
use std::io::Read;
#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[cfg(target_os = "freebsd")]
pub(crate) const FREEBSD_GUARDIANS: [&str; 2] = [
    "/usr/local/libexec/lurker/filesystems/lklfuse-host-guardian",
    "/usr/local/sbin/lklfuse-host-guardian",
];

#[cfg(target_os = "freebsd")]
pub(crate) fn freebsd_guardian() -> AppResult<&'static str> {
    for path in FREEBSD_GUARDIANS {
        if Path::new(path)
            .try_exists()
            .map_err(|e| AppError::io("Inspect FreeBSD guardian", e))?
        {
            trusted_privileged_executable(Path::new(path))?;
            return Ok(path);
        }
    }
    Err(AppError::new("Requires the FreeBSD LKL guardian"))
}

/// Resolve first and execute only the returned path. Every canonical ancestor
/// must be administrator-controlled, including the executable itself. Sticky
/// directories such as /tmp deliberately do not satisfy this boundary.
pub fn trusted_privileged_executable(path: &Path) -> AppResult<PathBuf> {
    let canonical = fs::canonicalize(path)
        .map_err(|e| AppError::io("Cannot resolve privileged executable", e))?;
    let executable = fs::metadata(&canonical)
        .map_err(|e| AppError::io("Cannot inspect privileged executable", e))?;
    if !executable.is_file() || executable.permissions().mode() & 0o111 == 0 {
        return Err(AppError::new(
            "Privileged component is not an executable file.",
        ));
    }
    validate_runtime_ownership(&canonical)?;
    Ok(canonical)
}

/// An unattended native close takes a configured source, never a caller's
/// mountpoint or mapper alias. Its ancestors must prevent path replacement
/// by other users while the worker resolves the source.
#[cfg(not(target_os = "macos"))]
pub fn trusted_privileged_storage_source(path: &Path) -> AppResult<PathBuf> {
    let source = fs::canonicalize(path)
        .map_err(|error| AppError::io("Resolve the configured vault source", error))?;
    let parent = source
        .parent()
        .ok_or_else(|| AppError::new("The filesystem root is not a vault source."))?;
    validate_runtime_ownership(parent)?;
    Ok(source)
}

fn validate_runtime_ownership(path: &Path) -> AppResult<()> {
    if !path.is_absolute() {
        return Err(AppError::new("Privileged runtime paths must be absolute."));
    }
    for ancestor in path.ancestors() {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|e| AppError::io("Cannot inspect privileged path ownership", e))?;
        if metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o022 != 0
        {
            return Err(AppError::new(format!(
                "Refusing elevated execution through an untrusted path: {}. Install an administrator-owned Lurker package first.",
                ancestor.display()
            )));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
pub(crate) fn persistent_parent() -> AppResult<()> {
    use std::os::unix::fs::DirBuilderExt;
    let path = Path::new("/var/db/lurker");
    match fs::DirBuilder::new().mode(0o755).create(path) {
        Ok(()) => fs::File::open("/var/db").and_then(|f| f.sync_all())
            .map_err(|e| AppError::io("Sync persistent directory", e))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(AppError::io("Create persistent directory", e)),
    }
    validate_runtime_ownership(path)
}

#[cfg(any(target_os = "openbsd", test))]
pub(crate) fn allow_cryfs_traversal(parent: &fs::File) -> std::io::Result<()> {
    let mut permissions = parent.metadata()?.permissions();
    if permissions.mode() & 0o011 != 0o011 {
        permissions.set_mode(permissions.mode() | 0o011);
        parent.set_permissions(permissions)?;
    }
    Ok(())
}

/// Private loader companions are read from their actual installation paths,
/// without following an alias into a different library or manifest inventory.
pub(crate) fn trusted_runtime_directory(path: &Path) -> AppResult<()> {
    validate_runtime_ownership(path)?;
    if !fs::symlink_metadata(path)
        .map_err(|e| AppError::io("Inspect private runtime directory", e))?
        .is_dir()
    {
        return Err(AppError::new(
            "Private runtime directory is not a directory.",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
pub(crate) fn trusted_runtime_file(path: &Path, limit: u64) -> AppResult<Vec<u8>> {
    validate_runtime_ownership(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| AppError::io("Open private runtime file", e))?;
    let metadata = file
        .metadata()
        .map_err(|e| AppError::io("Inspect private runtime file", e))?;
    if !metadata.is_file()
        || metadata.len() > limit
        || metadata.uid() != 0
        || metadata.permissions().mode() & 0o022 != 0
    {
        return Err(AppError::new(
            "Private runtime must be a bounded administrator-controlled regular file.",
        ));
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| AppError::io("Read private runtime file", e))?;
    if bytes.len() as u64 > limit {
        return Err(AppError::new(
            "Private runtime file exceeds its inventory limit.",
        ));
    }
    Ok(bytes)
}

/// Authorization agents come from administrator-controlled system directories,
/// never an interactive user's PATH. Return the canonical trusted executable.
pub fn trusted_system_executable(name: &str) -> AppResult<PathBuf> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        return Err(AppError::new("Invalid system authorization program name."));
    }
    for directory in [
        "/usr/bin",
        "/bin",
        "/usr/sbin",
        "/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/usr/pkg/bin",
        "/usr/pkg/sbin",
    ] {
        let path = Path::new(directory).join(name);
        if path.exists() {
            return trusted_privileged_executable(&path);
        }
    }
    Err(AppError::new(format!(
        "Required trusted system program not found: {name}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cryfs_parents_only_gain_search_access() {
        let root = crate::temporary_fixture().unwrap();
        let parent = fs::File::open(root.path()).unwrap();
        for (before, after) in [(0o700, 0o711), (0o711, 0o711), (0o755, 0o755)] {
            parent.set_permissions(fs::Permissions::from_mode(before)).unwrap();
            allow_cryfs_traversal(&parent).unwrap();
            assert_eq!(parent.metadata().unwrap().mode() & 0o7777, after);
        }
    }

    #[test]
    fn writable_staging_paths_cannot_be_elevated_even_through_aliases() {
        let directory =
            crate::temporary_directory().unwrap().join(format!("lurker-elevation-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let program = directory.join("helper");
        fs::write(&program, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let alias = directory.join("alias");
        std::os::unix::fs::symlink(&program, &alias).unwrap();
        assert!(trusted_privileged_executable(&program).is_err());
        assert!(trusted_privileged_executable(&alias).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn installed_system_program_resolves_to_a_trusted_absolute_path() {
        let program = ["/usr/bin/true", "/bin/true"]
            .into_iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .unwrap();
        let resolved = trusted_privileged_executable(program).unwrap();
        assert!(resolved.is_absolute());
        assert_eq!(resolved, fs::canonicalize(program).unwrap());
        assert_eq!(trusted_system_executable("true").unwrap(), resolved);
        assert!(trusted_system_executable("../sudo").is_err());
    }
}
