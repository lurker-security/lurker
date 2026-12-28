//! The router, authorization check and mount adapters must agree on one format.
use crate::{AppError, AppResult, VolumeType};
use std::{fs, io::ErrorKind, path::Path};

pub(crate) const PEFS_PROFILE: &str = "aes256-xts:600000";

pub(crate) fn detect_type(path: &Path) -> AppResult<VolumeType> {
    detect_type_for(path, std::env::consts::OS)
}

fn detect_type_for(path: &Path, os: &str) -> AppResult<VolumeType> {
    let candidates = [
        (VolumeType::Gocryptfs, "gocryptfs.conf"),
        (VolumeType::Cryfs, "cryfs.config"),
        (VolumeType::Cryptomator, "vault.cryptomator"),
    ];
    let mut found: Vec<_> = candidates
        .into_iter()
        .filter_map(|(kind, file)| path.join(file).is_file().then_some(kind))
        .collect();
    if VolumeType::Pefs.supports_platform(os) && pefs_profile(path)? {
        found.push(VolumeType::Pefs);
    }
    match found.as_slice() {
        [kind] => Ok(*kind),
        [] => Err(AppError::new(
            "Directory has no recognized encrypted-vault configuration.",
        )),
        _ => Err(AppError::new(
            "Directory contains conflicting encrypted-vault configurations.",
        )),
    }
}

fn pefs_profile(path: &Path) -> AppResult<bool> {
    let database = match fs::symlink_metadata(path.join(".pefs.db")) {
        Ok(info) => Some(info),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(AppError::io("Inspect PEFS verification database", error)),
    };
    // The link text declares the profile. Its target normally does not exist.
    match fs::read_link(path.join(".pefs.conf")) {
        Err(error) if error.kind() == ErrorKind::NotFound && database.is_none() => {
            return Ok(false)
        }
        Ok(link) if link.as_os_str() == PEFS_PROFILE => (),
        _ => {
            return Err(AppError::new(
                "This PEFS directory does not declare Lurker's AES-256-XTS/600000 profile.",
            ))
        }
    }
    if !database.is_some_and(|info| info.is_file() && info.len() > 0) {
        return Err(AppError::new(
            "PEFS requires a nonempty regular credential verification database.",
        ));
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::folder::is_folder;
    use std::os::unix::fs::symlink;

    #[test]
    fn pefs_profile_is_native_only_and_conflicts_with_each_portable_format() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path();
        symlink("aes256-xts:600000", path.join(".pefs.conf")).unwrap();
        fs::write(path.join(".pefs.db"), b"verifier").unwrap();
        let kind = detect_type_for(path, "freebsd").unwrap();
        assert_eq!(kind, VolumeType::Pefs);
        assert!(!is_folder(kind));
        assert!(detect_type_for(path, "linux").is_err());

        for marker in ["gocryptfs.conf", "cryfs.config", "vault.cryptomator"] {
            fs::write(path.join(marker), b"{}").unwrap();
            let error = detect_type_for(path, "freebsd").unwrap_err();
            assert!(error.message.contains("conflicting"));
            assert!(is_folder(detect_type_for(path, "linux").unwrap()));
            fs::remove_file(path.join(marker)).unwrap();
        }
    }

    #[test]
    fn malformed_pefs_markers_never_select_a_backend() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path();
        let config = path.join(".pefs.conf");
        let database = path.join(".pefs.db");
        let refused = || assert!(detect_type_for(path, "freebsd").is_err());
        fs::write(&database, b"verifier").unwrap();
        refused();
        fs::write(&config, PEFS_PROFILE).unwrap();
        refused();
        fs::remove_file(&config).unwrap();
        symlink("aes256-xts:1", &config).unwrap();
        refused();
        fs::remove_file(&config).unwrap();
        symlink(PEFS_PROFILE, &config).unwrap();
        fs::remove_file(&database).unwrap();
        refused();
        fs::write(&database, []).unwrap();
        refused();
        fs::remove_file(&database).unwrap();
        fs::create_dir(&database).unwrap();
        refused();
        fs::remove_dir(&database).unwrap();
        fs::write(path.join("other"), b"unrelated").unwrap();
        symlink("other", &database).unwrap();
        refused();
        fs::write(path.join("cryfs.config"), b"{}").unwrap();
        refused();
    }
}
