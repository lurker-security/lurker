//! Shared by source checks only. Installed commands do not read test settings.
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

fn private(path: &Path, uid: u32) -> io::Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
        _ => {}
    }
    let info = fs::symlink_metadata(path)?;
    if !info.is_dir() || info.uid() != uid || info.mode() & 0o777 != 0o700 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub fn directory(uid: u32) -> io::Result<PathBuf> {
    let base = Path::new(if cfg!(target_os = "macos") {
        "/opt/srv/build/lurker"
    } else {
        "/srv/build/lurker"
    });
    let path = if uid == 0 {
        let parent = base.join("protected");
        for ancestor in parent.ancestors() {
            let info = fs::symlink_metadata(ancestor)?;
            if !info.is_dir() || info.uid() != 0 || info.mode() & 0o022 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        parent.join("tmp")
    } else {
        let temp = std::env::temp_dir();
        if temp == Path::new("/tmp")
            || temp == Path::new("/var/tmp")
            || temp == Path::new("/private/tmp")
            || (cfg!(target_os = "macos")
                && (temp.starts_with("/var/folders") || temp.starts_with("/private/var/folders")))
        {
            base.join("workspace/tmp")
        } else {
            temp
        }
    };
    if !path.is_absolute() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    private(&path, uid)?;
    path.canonicalize()
}
