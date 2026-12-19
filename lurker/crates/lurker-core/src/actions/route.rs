use super::{
    common::io_error, method_name, on_platform, size_gib, volume_type, Action, Request, Secrets,
};
use crate::{
    file_crypto::{self, FileBackend},
    *,
};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

pub enum Route {
    Storage(CommandAction),
    Shutdown(UnmountCommand),
    Sessions,
    Generate,
    File(FileBackend),
    Shredder,
    Methods,
    Migrate,
    Native(VolumeType),
}

pub fn matches_session(v: &ActiveVolume, target: &Path) -> bool {
    let same = |p: &Path| {
        p == target
            || fs::metadata(p).is_ok_and(|a| {
                fs::metadata(target).is_ok_and(|b| a.dev() == b.dev() && a.ino() == b.ino())
            })
    };
    v.source_path.as_deref().is_some_and(same)
        || v.mountpoint.as_deref().is_some_and(same)
        || same(&v.mapper_path)
        || target == Path::new(&v.mapper_name)
}

fn session_details(v: &ActiveVolume) -> (&str, &'static str) {
    let backend = v.backend.as_deref().unwrap_or("unknown");
    let authority = match (v.mountpoint.is_some(), v.privilege_mode, backend) {
        (false, _, _) => "none",
        (_, PrivilegeMode::Unprivileged, "lurker-veracrypt" | "lurker-luks") => "login-user",
        (_, PrivilegeMode::Privileged, "cryptsetup" | "cryptsetup-tcrypt" | "lurker-tcplay"
            | "veracrypt-md" | "veracrypt-vnd") => "administrator",
        // A macOS filesystem service may have separate authority. Never
        // derive its privileges from the VeraCrypt process or a display path.
        _ => "unknown",
    };
    (backend, authority)
}

#[test]
fn a_mapper_path_cannot_prove_session_backend_or_filesystem_authority() {
    let mut row: ActiveVolume = serde_json::from_value(serde_json::json!({
        "mapper_name":"arbitrary", "mapper_path":"/private/raw/volume",
        "mountpoint":"/view", "privilege_mode":"unprivileged"
    })).unwrap();
    assert_eq!(session_details(&row), ("unknown", "unknown"));
    row.backend = Some("lurker-luks".into());
    assert_eq!(session_details(&row), ("lurker-luks", "login-user"));
    row.backend = Some("veracrypt-macfuse".into());
    assert_eq!(session_details(&row), ("veracrypt-macfuse", "unknown"));
}

fn storage_kind(path: &Path) -> AppResult<SourceKind> {
    match fs::symlink_metadata(path){
        Ok(m) if m.file_type().is_block_device()||(!cfg!(target_os="linux")&&m.file_type().is_char_device()) => Ok(SourceKind::Block),
        Ok(m) if m.is_file()=>Ok(SourceKind::File),
        Ok(_)=>Err(AppError::new("Choose a regular file or native device. Directory creation requires a directory method.")),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(SourceKind::File),
        Err(e)=>Err(io_error(e))
    }
}

pub(crate) fn luks_header(path: &Path) -> Option<VolumeType> {
    let m = path.metadata().ok()?;
    if !m.is_file() && !m.file_type().is_block_device() {
        return None;
    }
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = File::options().read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path).ok()?;
    let actual = file.metadata().ok()?;
    if (m.dev(), m.ino()) != (actual.dev(), actual.ino()) {
        return None;
    }
    read_header(&mut file)
}

fn read_header(file: &mut File) -> Option<VolumeType> {
    let mut header = [0; 8];
    file.read_exact(&mut header).ok()?;
    match &header {
        b"LUKS\xba\xbe\0\x01" => Some(VolumeType::Luks1),
        b"LUKS\xba\xbe\0\x02" => Some(VolumeType::Luks),
        _ => None,
    }
}

/// For the automatic vault selector only. Never probe devices or wait on a FIFO.
/// This hint cannot authorize an operation. Routing inspects the source again.
pub fn file_method_hint(path: &Path) -> Option<VolumeType> {
    use std::os::unix::fs::OpenOptionsExt;
    let before = path.metadata().ok()?;
    if !before.is_file() { return None; }
    let mut file = File::options().read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
        .open(path).ok()?;
    let actual = file.metadata().ok()?;
    if !actual.is_file() || (before.dev(), before.ino()) != (actual.dev(), actual.ino()) {
        return None;
    }
    read_header(&mut file)
}

#[test]
fn automatic_selector_requires_an_identified_regular_file() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(file_method_hint(dir.path()), None);
    let path = dir.path().join("vault");
    for (header, kind) in [
        (b"LUKS\xba\xbe\0\x01", Some(VolumeType::Luks1)),
        (b"LUKS\xba\xbe\0\x02", Some(VolumeType::Luks)),
        (b"LUKS\xba\xbe\0\x03", None),
    ] {
        fs::write(&path, header).unwrap();
        assert_eq!(file_method_hint(&path), kind);
    }
}

#[cfg(any(test, target_os = "linux"))]
fn use_user_vc(file: bool, supported_fs: bool, root: bool, ready: impl FnOnce() -> bool) -> bool {
    file && supported_fs && !root && ready()
}
fn close_access(req: &Request, kind: &mut VolumeType, source: &Path) -> AppResult<PrivilegeMode> {
    use PrivilegeMode::*;
    let requested = req.requested_mode();
    let mismatch = || AppError::new("Mode or method does not match the active file vault owner.");
    #[allow(unused_mut)]
    let mut owner = Privileged;
    #[cfg(target_os = "linux")]
    if effective_uid() != 0 {
        if let Some(actual) = crate::userspace::owner(source)? {
            if (*kind != VolumeType::Auto && *kind != actual) || req.has("tag") {
                return Err(mismatch());
            }
            *kind = actual;
            owner = Unprivileged;
        }
    }
    #[cfg(target_os = "macos")]
    if matches!(*kind, VolumeType::Auto | VolumeType::Veracrypt) {
        let sessions = crate::list_active_volumes()?;
        let mut matches = sessions.iter().filter(|v| matches_session(v, source));
        if let Some(row) = matches.next() {
            if matches.next().is_some() {
                return Err(mismatch());
            }
            if row.privilege_mode == Unprivileged
                && row.backend.as_deref() == Some("veracrypt-macfuse")
                && row.source_path.as_ref().is_some_and(|p| p.is_file())
            {
                *kind = VolumeType::Veracrypt;
                owner = Unprivileged;
            }
        }
        if requested.is_some() && owner != Unprivileged {
            return Err(mismatch());
        }
    }
    if let Some(mode) = requested {
        if mode != owner {
            return Err(mismatch());
        }
        if owner == Privileged {
            if !source.is_file() && !source.is_dir() {
                return Err(mismatch());
            }
            #[cfg(target_os = "linux")]
            {
                let target = crate::linux::resolve_umount_target(source, req.text("tag"))?;
                crate::linux::verify_file_vault_target(&target)?;
            }
            #[cfg(not(target_os = "linux"))]
            if !matches!(
                *kind,
                VolumeType::Veracrypt | VolumeType::Luks1 | VolumeType::Auto
            ) || !matches!(std::env::consts::OS, "freebsd" | "openbsd" | "dragonfly")
            {
                return Err(mismatch());
            }
        }
    }
    Ok(owner)
}

fn access(req: &Request, kind: VolumeType, source: &Path) -> AppResult<PrivilegeMode> {
    use PrivilegeMode::*;
    if !matches!(
        req.action,
        Action::Create | Action::Encrypt | Action::Mount | Action::Open | Action::Decrypt
    ) {
        return Ok(Privileged);
    }
    let create = matches!(req.action, Action::Create | Action::Encrypt);
    let file = if create {
        !kind.is_directory() && storage_kind(source)? == SourceKind::File
    } else {
        source.is_file()
    };
    let fs = req.text("filesystem").and_then(CreateFilesystem::parse);
    if let Some(mode) = req.requested_mode() {
        if !file {
            return Err(AppError::new("--mode requires a regular file vault."));
        }
        if req.has("tag")
            && (mode != Privileged || !matches!(kind, VolumeType::Luks | VolumeType::Luks1))
        {
            return Err(AppError::new("--tag requires a native Linux LUKS mapping."));
        }
        let cipher = create.then(|| req.text("cipher").and_then(CreateCipher::parse).unwrap_or_default());
        return vault_modes::choice(req.action, kind, mode, fs)
            .for_profile(vault_modes::Credential::from_keyfile(req.has("key-file")), cipher)
            .require();
    }
    if kind == VolumeType::Veracrypt {
        #[cfg(target_os = "macos")]
        if file {
            return Ok(Unprivileged);
        }
        #[cfg(target_os = "linux")]
        if use_user_vc(
            file,
            fs != Some(CreateFilesystem::Zfs),
            effective_uid() == 0,
            || crate::userspace::readiness(kind, req.action != Action::Open).is_ok(),
        ) {
            return Ok(Unprivileged);
        }
    }
    Ok(Privileged)
}

impl Request {
    pub fn sessions(&self, mut list: Vec<ActiveVolume>) -> AppResult<String> {
        if let Some(target) = self.paths.first() {
            list.retain(|v| matches_session(v, target));
            if list.len() != 1 {
                return Err(AppError::new(
                    "Target must identify exactly one active session.",
                ));
            }
        }
        let state = |v: &ActiveVolume| {
            if v.mountpoint.is_some() {
                "Mounted"
            } else {
                "Unlocked"
            }
        };
        if self.has("json") {
            let mut rows = vec![];
            for v in list {
                let mut row = serde_json::to_value(&v)
                    .map_err(|_| AppError::new("Session path cannot be expressed in JSON."))?;
                row["state"] = state(&v).into();
                row["effective_mode"] = v.privilege_mode.as_str().into();
                let (backend, authority) = session_details(&v);
                row["backend"] = backend.into();
                row["filesystem_authority"] = authority.into();
                rows.push(row);
            }
            return Ok(if self.action == Action::SessionStatus {
                rows.remove(0).to_string()
            } else {
                serde_json::Value::Array(rows).to_string()
            });
        }
        if list.is_empty() {
            return Ok("No active sessions.".into());
        }
        Ok(list
            .iter()
            .map(|v| {
                format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    state(v),
                    v.privilege_mode.as_str(),
                    session_details(v).0,
                    session_details(v).1,
                    v.source_path.as_deref().unwrap_or(&v.mapper_path).display(),
                    v.mountpoint.as_deref().unwrap_or(&v.mapper_path).display()
                )
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }

    pub fn route(&self, secrets: &Secrets) -> AppResult<Route> {
        use Action::*;
        let action = self.action;
        match action {
            SessionList | SessionStatus => return Ok(Route::Sessions),
            Scramble | Shred => return Ok(Route::Shredder),
            GeneratePassphrase | GenerateKeyFile => return Ok(Route::Generate),
            MethodList | MethodBenchmark => return Ok(Route::Methods),
            MigrateEncryption => return Ok(Route::Migrate),
            _ => (),
        }
        if let Some(backend) = self.method().and_then(FileBackend::parse) {
            return Ok(Route::File(backend));
        }
        let source = self
            .paths
            .first()
            .ok_or_else(|| AppError::new("Supply a source or choose a file method."))?;
        let create = matches!(action, Create | Encrypt);
        let mount = matches!(action, Mount | Decrypt | Open);
        let close = matches!(action, Unmount | Close | SessionClose);
        if action == Encrypt && self.paths.len() == 2 {
            return Err(AppError::new(
                "File encryption requires --method age, gnupg or openssl.",
            ));
        }
        let mut kind = self.method().and_then(volume_type).unwrap_or_else(|| {
            if create {
                VolumeType::default_create()
            } else {
                VolumeType::Auto
            }
        });
        let file_identity = if mount {
            source.metadata().ok().filter(|m| m.is_file()).map(|m| (m.dev(), m.ino()))
        } else {
            None
        };
        if self.has("mode") && mount && file_identity.is_none() {
            return Err(AppError::new("--mode requires a regular file vault."));
        }
        if !create && !close && action != EnableEncryption {
            if kind == VolumeType::Auto && source.is_dir() {
                kind = crate::folder::detect_type(source)?;
            } else if source.is_file() {
                if let Some(actual) = luks_header(source) {
                    if kind != VolumeType::Auto
                        && kind != actual
                        && !matches!(action, MigrateEncryption | Convert)
                    {
                        return Err(AppError::new(
                            "Requested method conflicts with the LUKS header.",
                        ));
                    }
                    if !matches!(action, MigrateEncryption | Convert) {
                        kind = actual
                    }
                } else if kind == VolumeType::Auto
                    && matches!(action, Decrypt | MetadataDump | Check)
                {
                    if let Some(backend) =
                        file_crypto::operations::detect(source)?.and_then(FileBackend::parse)
                    {
                        if self.has("mode") {
                            return Err(AppError::new(
                                "--mode does not apply to single-file encryption.",
                            ));
                        }
                        return Ok(Route::File(backend));
                    }
                }
                if kind == VolumeType::Auto && cfg!(target_os = "linux") {
                    return Err(AppError::new("Unidentified source. Select --method veracrypt for a VeraCrypt vault or specify the file method."));
                }
            }
        }
        // A device header may only be readable by the authorized process.
        // The keyslot engine checks the actual LUKS version before any change.
        if cfg!(target_os = "linux")
            && kind == VolumeType::Auto
            && matches!(action, AddKey | RemoveKey)
            && storage_kind(source)? == SourceKind::Block
        {
            kind = VolumeType::Luks;
        }
        if kind != VolumeType::Auto {
            let name = method_name(kind);
            if !action.spec().supports(name) || !on_platform(name, std::env::consts::OS) {
                return Err(AppError::new(format!(
                    "{} with {name} is unavailable on this host.",
                    action.spec().name
                )));
            }
        }
        if action == Open && source.is_dir() {
            return Err(AppError::new("Use mount for a directory."));
        }
        if action == Close && source.is_dir() {
            return Err(AppError::new(
                "Use close with the vault source or unmount with a mountpoint.",
            ));
        }
        if action == SessionClose && cfg!(target_os = "macos") {
            return Err(AppError::new("sessionClose is available on Linux and BSD."));
        }
        let privilege_mode = if close && (kind == VolumeType::Auto
            || vault_modes::eligible(std::env::consts::OS, kind)
            || self.requested_mode().is_some())
        {
            close_access(self, &mut kind, source)?
        } else {
            access(self, kind, source)?
        };
        if self.has("tag")
            && (privilege_mode == PrivilegeMode::Unprivileged
                || !matches!(
                    kind,
                    VolumeType::Luks | VolumeType::Luks1 | VolumeType::Auto
                ))
        {
            return Err(AppError::new("--tag requires a native Linux LUKS mapping."));
        }
        let tag = self.text("tag").map(str::to_owned);
        let keyfile = self.path("key-file").map(Path::to_owned);
        let peer_sources = self
            .path("member")
            .map(Path::to_owned)
            .into_iter()
            .collect::<Vec<_>>();
        let force = self.has("force");
        let command = if create {
            if kind.is_directory() {
                self.only("method key-file")?
            } else {
                self.only("method mode force size filesystem member key-file cipher")?
            }
            let source_kind = if kind.is_directory() {
                SourceKind::Directory
            } else {
                storage_kind(source)?
            };
            let size_gb = self.text("size").map(size_gib).transpose()?;
            match source_kind {
                SourceKind::Block if !force || size_gb.is_some() => {
                    return Err(AppError::new(
                        "Device creation requires --force and no size.",
                    ))
                }
                SourceKind::File if size_gb.is_none() => {
                    return Err(AppError::new("File creation requires --size SIZE."))
                }
                SourceKind::File if !force && source.exists() => {
                    return Err(AppError::new(
                        "File exists. Use --force only for an intentional replacement.",
                    ))
                }
                _ => (),
            }
            if self.has("cipher")
                && !matches!(
                    kind,
                    VolumeType::Luks | VolumeType::Luks1 | VolumeType::Veracrypt
                )
            {
                return Err(AppError::new("This method uses its native cipher."));
            }
            CommandAction::Create(CreateCommand {
                target: source.clone(),
                privilege_mode,
                force,
                volume_type: kind,
                source_kind,
                peer_sources,
                size_gb,
                cipher: self
                    .text("cipher")
                    .and_then(CreateCipher::parse)
                    .unwrap_or_default(),
                filesystem: self.text("filesystem").and_then(CreateFilesystem::parse),
                passphrase: secrets.new.clone(),
                keyfile,
            })
        } else if mount {
            self.only("method mode key-file tag member degraded")?;
            if kind.is_directory() && tag.is_some() {
                return Err(AppError::new("Tags require LUKS."));
            }
            if !source.exists() && !(kind == VolumeType::Raid1c && self.has("degraded")) {
                return Err(AppError::new("Source does not exist."));
            }
            CommandAction::Mount(MountCommand {
                file_identity: file_identity.filter(|_| vault_modes::eligible(std::env::consts::OS, kind)),
                open_only: action == Open,
                source: source.clone(),
                mountpoint: self.paths.get(1).cloned().unwrap_or_default(),
                privilege_mode,
                allow_degraded: self.has("degraded"),
                volume_type: kind,
                peer_sources,
                tag,
                passphrase: secrets.current.clone(),
                keyfile,
                readonly: false,
            })
        } else if close {
            let close = UnmountCommand {
                assert_file_vault: self.requested_mode().is_some(),
                target: source.clone(),
                tag,
                volume_type: kind,
                privilege_mode,
                force,
            };
            if action == SessionClose {
                return Ok(Route::Shutdown(close));
            }
            CommandAction::Unmount(close)
        } else if matches!(action, AddKey | RemoveKey)
            && matches!(kind, VolumeType::Luks | VolumeType::Luks1)
        {
            let operation = if action == AddKey {
                KeyslotOperation::Add
            } else {
                KeyslotOperation::Remove
            };
            CommandAction::Keyslots(KeyslotsCommand {
                source: source.clone(),
                privilege_mode,
                operation,
                slot: self
                    .text("key-slot")
                    .or_else(|| self.text("new-key-slot"))
                    .and_then(|v| v.parse().ok()),
                passphrase: secrets.current.clone(),
                keyfile,
                new_passphrase: secrets.new.clone(),
                new_keyfile: self.path("new-key-file").map(PathBuf::from),
            })
        } else {
            return Ok(Route::Native(kind));
        };
        crate::validate_platform(&command)?;
        crate::credentials::validate_request(&command)?;
        Ok(Route::Storage(command))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn route(args: &[&str]) -> AppResult<Route> {
        Request::parse(&args.iter().map(Into::into).collect::<Vec<_>>())?.route(&Secrets::default())
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn explicit_mode_refuses_before_credentials_and_mutation() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("new");
        let path = vault.to_str().unwrap();
        for kind in ["luks1", "luks2"] {
            assert!(route(&[
                "create",
                "--method",
                kind,
                "--mode=unprivileged",
                "--size",
                "1GiB",
                "--filesystem=zfs",
                path
            ])
            .is_err());
            assert!(!vault.exists());
        }
        assert!(route(&[
            "open",
            "--method",
            "veracrypt",
            "--mode",
            "privileged",
            dir.path().to_str().unwrap()
        ])
        .is_err());
        assert!(route(&["close", "--mode", "unprivileged", path]).is_err());
        assert!(route(&["close", "--mode", "privileged", path]).is_err());
    }
    #[test]
    fn authority_selection_is_lazy_and_least_privileged() {
        assert!(use_user_vc(true, true, false, || true));
        assert!(!use_user_vc(true, true, false, || false));
        for (file, fs, root) in [
            (false, true, false),
            (true, false, false),
            (true, true, true),
        ] {
            assert!(!use_user_vc(file, fs, root, || panic!("ineligible probe")));
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn helper_rechecks_file_identity_across_aliases_before_unlock() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("vault");
        let alias = dir.path().join("alias");
        fs::write(&source, b"LUKS\xba\xbe\0\x02").unwrap();
        std::os::unix::fs::symlink(&source, &alias).unwrap();
        let Route::Storage(request) = route(&["open", alias.to_str().unwrap()]).unwrap() else {
            panic!("Expected a vault");
        };
        let payload = serde_json::to_vec(&request).unwrap();
        let received = serde_json::from_slice(&payload).unwrap();
        crate::validate_platform(&received).unwrap();
        fs::rename(&source, dir.path().join("original")).unwrap();
        fs::write(&source, b"LUKS\xba\xbe\0\x02").unwrap();
        assert!(crate::validate_platform(&received).is_err());
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn alias_and_unlock_routes_are_distinct() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("container");
        let path = file.to_str().unwrap();
        for spelling in ["create", "encrypt"] {
            assert!(matches!(
                route(&[spelling, "--size", "64MiB", path]).unwrap(),
                Route::Storage(CommandAction::Create(_))
            ));
        }
        fs::write(path, b"LUKS\xba\xbe\0\x01").unwrap();
        assert!(
            matches!(route(&["open",path]).unwrap(),Route::Storage(CommandAction::Mount(c)) if c.open_only&&c.volume_type==VolumeType::Luks1)
        );
        assert!(route(&["mount", path]).is_err());
        assert!(route(&["open", "--method", "luks2", path]).is_err());
        for spelling in ["mount", "decrypt"] {
            assert!(
                matches!(route(&[spelling,path,"mnt"]).unwrap(),Route::Storage(CommandAction::Mount(c)) if !c.open_only)
            );
        }
        fs::write(path, b"unidentified").unwrap();
        assert!(route(&["open", path]).is_err());
    }
}
