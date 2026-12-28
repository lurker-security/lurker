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
    Benchmark,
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
        (_, PrivilegeMode::Privileged, "cryptsetup" | "cryptsetup-tcrypt" | "tcplay"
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
    row.backend = Some("tcplay".into());
    row.privilege_mode = PrivilegeMode::Privileged;
    assert_eq!(session_details(&row), ("tcplay", "administrator"));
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
    if m.is_file() {
        return file_method_hint(path);
    }
    if !m.file_type().is_block_device() {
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

/// Never probe devices or wait on a FIFO for automatic file selection.
/// Dispatch rechecks the identity before authorizing an operation.
pub fn file_method_hint(path: &Path) -> Option<VolumeType> {
    let before = path.metadata().ok()?;
    if !before.is_file() {
        return None;
    }
    #[cfg(target_os = "linux")]
    let mut file = crate::linux_source::open_regular(path).ok()?;
    #[cfg(not(target_os = "linux"))]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        File::options()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_NOFOLLOW)
            .open(path.canonicalize().ok()?)
            .ok()?
    };
    let actual = file.metadata().ok()?;
    if !actual.is_file() || (before.dev(), before.ino()) != (actual.dev(), actual.ino()) {
        return None;
    }
    read_header(&mut file)
}

#[test]
fn automatic_selector_requires_an_identified_regular_file() {
    let dir = crate::temporary_fixture().unwrap();
    assert_eq!(file_method_hint(dir.path()), None);
    let path = dir.path().join("vault");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&path, &alias).unwrap();
    for (header, kind) in [
        (b"LUKS\xba\xbe\0\x01", Some(VolumeType::Luks1)),
        (b"LUKS\xba\xbe\0\x02", Some(VolumeType::Luks)),
        (b"LUKS\xba\xbe\0\x03", None),
    ] {
        fs::write(&path, header).unwrap();
        assert_eq!(file_method_hint(&path), kind);
        assert_eq!(file_method_hint(&alias), kind);
    }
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
        let mode = req.fixed_file_mode(std::env::consts::OS, *kind).unwrap_or(mode);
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
        Action::Create | Action::Open
    ) {
        return Ok(Privileged);
    }
    let create = req.action == Action::Create;
    let operation = if create {
        vault_modes::Operation::Create
    } else if req.has("no-mount") {
        vault_modes::Operation::Unlock
    } else {
        vault_modes::Operation::Mount
    };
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
        let mode = req.fixed_file_mode(std::env::consts::OS, kind).unwrap_or(mode);
        let cipher = create.then(|| req.text("cipher").and_then(CreateCipher::parse).unwrap_or_default());
        return vault_modes::choice_with_tag(operation, kind, mode, fs, req.has("tag"))
            .for_profile(vault_modes::Credential::from_keyfile(req.has("key-file")), cipher)
            .require();
    }
    if file {
        return Ok(vault_modes::preferred_file_mode(kind, || {
            vault_modes::choice(operation, kind, Unprivileged, fs).available
        }));
    }
    Ok(Privileged)
}

impl Request {
    /// The CLI accepts either mode on a platform with a single file provider.
    /// Keep the original option for scope checks and file-only close assertions.
    pub fn fixed_file_mode(&self, os: &str, kind: VolumeType) -> Option<PrivilegeMode> {
        self.requested_mode()?;
        match vault_modes::file_modes(os, kind) {
            [only] => Some(*only),
            // Only the authorized BSD process can read the session registry.
            // It checks that the target is an owned LUKS or VeraCrypt file.
            [] if kind == VolumeType::Auto && self.action == Action::Close
                && matches!(os, "freebsd" | "openbsd" | "dragonfly") =>
            {
                Some(PrivilegeMode::Privileged)
            }
            _ => None,
        }
    }

    pub fn sessions(&self, mut list: Vec<ActiveVolume>) -> AppResult<String> {
        let single = self.paths.len() == 2;
        if single {
            let target = &self.paths[1];
            #[cfg(target_os = "macos")]
            let resolved = if target.starts_with("/dev") {
                crate::macos::apple_device(target)?
            } else {
                None
            };
            #[cfg(target_os = "macos")]
            let target = resolved.as_ref().unwrap_or(target);
            list.retain(|row| matches_session(row, target));
            if list.is_empty() { return Err(AppError::new("Target is untracked.")); }
            if list.len() != 1 { return Err(AppError::new("Ambiguous session target.")); }
        }
        if self.has("json") {
            let mut rows = vec![];
            for v in list {
                let mut row = serde_json::to_value(&v)
                    .map_err(|_| AppError::new("Session path cannot be expressed in JSON."))?;
                row["state"] = v.state().into();
                row["kind"] = v.category().into();
                row["effective_mode"] = v.privilege_mode.as_str().into();
                let (backend, authority) = session_details(&v);
                row["backend"] = backend.into();
                row["filesystem_authority"] = authority.into();
                rows.push(row);
            }
            return Ok(if single {
                rows.remove(0).to_string()
            } else {
                serde_json::Value::Array(rows).to_string()
            });
        }
        if list.is_empty() {
            return Ok("No active sessions.".into());
        }
        let mut table = String::from("STATE               KIND       METHOD       SOURCE  MOUNTPOINT");
        for v in list {
            let (backend, authority) = session_details(&v);
            table.push_str(&format!(
                "\n{:<19} {:<10} {:<12} {}  {}",
                v.state(), v.category(), v.method, v.source().display(),
                v.mountpoint.as_deref().unwrap_or(Path::new("—")).display()
            ));
            if single {
                table.push_str(&format!("\nMapping  {}\nFilesystem  {}\nBackend  {backend}\nMode  {}\nFilesystem authority  {}",
                    v.mapper_path.display(), v.filesystem_type.as_deref().unwrap_or("—"), v.privilege_mode.as_str(), authority));
            }
        }
        Ok(table)
    }

    pub fn route(&self, secrets: &Secrets) -> AppResult<Route> {
        use Action::*;
        let action = self.action;
        match action {
            Session => return Ok(Route::Sessions),
            Scramble | Shred => return Ok(Route::Shredder),
            GeneratePassphrase | GenerateKeyFile => return Ok(Route::Generate),
            Benchmark => return Ok(Route::Benchmark),
            _ => (),
        }
        if let Some(backend) = self.method().and_then(FileBackend::parse) {
            return Ok(Route::File(backend));
        }
        let source = self
            .paths
            .first()
            .ok_or_else(|| AppError::new("Supply a source or choose a file method."))?;
        let create = action == Create;
        let mount = action == Open;
        let open_only = self.has("no-mount");
        let close = action == Close;
        if action == Decrypt {
            return file_crypto::operations::detect(source)?
                .and_then(FileBackend::parse)
                .map(Route::File)
                .ok_or_else(|| AppError::new("Unrecognized encrypted file. Choose --method age, gnupg or openssl."));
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
        let open_vault = if mount && !open_only && !source.is_dir() {
            crate::tracking::source_row(source)
        } else { None };
        if kind == VolumeType::Auto {
            if let Some(row) = &open_vault {
                kind = volume_type(&row.method).unwrap_or(kind);
            }
        }
        if !create && !close {
            if kind == VolumeType::Auto && source.is_dir() {
                kind = crate::folder::detect_type(source)?;
            } else if source.is_file() {
                if let Some(actual) = file_method_hint(source) {
                    if kind != VolumeType::Auto
                        && kind != actual
                    {
                        return Err(AppError::new(
                            "Requested method conflicts with the LUKS header.",
                        ));
                    }
                    kind = actual;
                } else if kind == VolumeType::Auto
                    && matches!(action, MetadataDump | Check)
                {
                    if let Some(backend) =
                        file_crypto::operations::detect(source)?.and_then(FileBackend::parse)
                    {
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
        if open_only && (kind.is_directory() || source.is_dir()) {
            return Err(AppError::new("--no-mount is available only for vaults."));
        }
        let privilege_mode = if let Some(row) = open_vault.filter(|_|self.requested_mode().is_none()) {
            row.privilege_mode
        } else if close && (kind == VolumeType::Auto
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
        let force = self.has("force");
        let command = if create {
            if kind.is_directory() {
                self.only("method key-file")?
            } else {
                self.only("method mode force size filesystem key-file cipher")?
            }
            let source_kind = if kind.is_directory() {
                SourceKind::Directory
            } else {
                storage_kind(source)?
            };
            let size_gb = self.text("size").map(size_gib).transpose()?;
            match source_kind {
                SourceKind::Block if kind == VolumeType::Apple && self.has("filesystem") => {
                    return Err(AppError::new("Apple devices always use encrypted APFS. Omit --filesystem."))
                }
                SourceKind::Block if !force || size_gb.is_some() => {
                    return Err(AppError::new(
                        "Device creation requires --force and no size.",
                    ))
                }
                SourceKind::File if kind == VolumeType::Apple && source.starts_with("/dev") => {
                    return Err(AppError::new("Select an existing Apple device."))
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
            self.only("method mode no-mount key-file tag")?;
            if kind.is_directory() && tag.is_some() {
                return Err(AppError::new("Tags require LUKS."));
            }
            if !source.exists() {
                return Err(AppError::new("Source does not exist."));
            }
            CommandAction::Mount(MountCommand {
                file_identity: file_identity.filter(|_| vault_modes::eligible(std::env::consts::OS, kind)),
                open_only,
                source: source.clone(),
                mountpoint: self.paths.get(1).cloned().unwrap_or_default(),
                privilege_mode,
                volume_type: kind,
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
            if self.has("timeout") {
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
        let dir = crate::temporary_fixture().unwrap();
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
    fn both_mode_values_resolve_to_the_only_supported_file_mode() {
        use PrivilegeMode::{Privileged, Unprivileged};
        use VolumeType::{Auto, Luks, Luks1, Veracrypt};
        for value in ["privileged", "unprivileged"] {
            let mut req = Request::parse(&["open".into(), "vault".into(), "view".into()]).unwrap();
            assert_eq!(req.fixed_file_mode("macos", Veracrypt), None);
            // Simulate a parsed option independently of the test runner's uid.
            req.options.insert("mode".into(), vec![value.into()]);
            assert_eq!(req.fixed_file_mode("macos", Veracrypt), Some(Unprivileged));
            assert_eq!(req.fixed_file_mode("dragonfly", Luks1), Some(Privileged));
            for os in ["openbsd", "freebsd", "dragonfly"] {
                assert_eq!(req.fixed_file_mode(os, Veracrypt), Some(Privileged));
                assert_eq!(req.fixed_file_mode(os, Auto), None);
            }
            assert_eq!(req.fixed_file_mode("linux", Luks), None);
            assert_eq!(req.fixed_file_mode("linux", Veracrypt), None);
            assert_eq!(req.fixed_file_mode("macos", Luks1), None);
            req.action = Action::Close;
            assert_eq!(req.fixed_file_mode("openbsd", Auto), Some(Privileged));
            assert_eq!(req.fixed_file_mode("linux", Auto), None);
        }
    }
    #[test]
    fn close_and_unmount_resolve_the_same_live_target() {
        let row: ActiveVolume = serde_json::from_value(serde_json::json!({
            "mapper_name":"lurker_test", "mapper_path":"/dev/mapper/lurker_test",
            "source_path":"/example/vault", "mountpoint":"/example/view",
            "method":"luks2", "backend":"cryptsetup", "privilege_mode":"privileged"
        })).unwrap();
        for action in ["unmount", "close"] {
            let Route::Storage(cmd) = route(&[action, "/example/view"]).unwrap() else { panic!() };
            let wire = serde_json::to_vec(&cmd).unwrap();
            let CommandAction::Unmount(c) = serde_json::from_slice(&wire).unwrap() else { panic!() };
            assert_eq!(c.mounted_session(vec![row.clone()]).unwrap(), row);
            assert!(c.mounted_session(vec![row.clone(), row.clone()]).is_err());
            #[cfg(target_os = "linux")]
            {
                let mut tagged = c.clone();
                tagged.tag = Some(" work vault ".into());
                let mut other = row.clone();
                other.mapper_name = "lurker_work_vault".into();
                assert_eq!(tagged.mounted_session(vec![row.clone(), other.clone()]).unwrap(), other);
            }
            let mut stale = row.clone();
            stale.mountpoint = None;
            assert!(c.mounted_session(vec![stale]).is_err());
            let mut directory = row.clone();
            directory.backend = Some("cryfs".into());
            directory.method = "cryfs".into();
            assert!(c.mounted_session(vec![directory]).is_ok());
        }
        #[cfg(target_os = "linux")]
        assert!(matches!(route(&["unmount", "--method", "luks2", "--timeout", "5", "/example/vault"]), Ok(Route::Shutdown(_))));
    }

    #[test]
    #[cfg(not(target_os = "dragonfly"))]
    fn directory_open_requires_a_mountpoint_and_close_ends_the_session() {
        let dir = crate::temporary_fixture().unwrap();
        fs::write(dir.path().join("cryfs.config"), []).unwrap();
        let path = dir.path().to_str().unwrap();
        for name in ["open", "mount"] {
            assert!(matches!(route(&[name, path, "view"]).unwrap(),
                Route::Storage(CommandAction::Mount(c)) if !c.open_only && c.volume_type == VolumeType::Cryfs));
            assert!(route(&[name, "--no-mount", path]).is_err());
        }
        for name in ["close", "unmount"] {
            assert!(matches!(route(&[name, "--method", "cryfs", path]).unwrap(),
                Route::Storage(CommandAction::Unmount(c)) if c.volume_type == VolumeType::Cryfs));
        }
    }

    #[test]
    fn pefs_open_and_mount_require_freebsd_native_authorization() {
        let dir = crate::temporary_fixture().unwrap();
        let path = dir.path().to_str().unwrap();
        std::os::unix::fs::symlink("aes256-xts:600000", dir.path().join(".pefs.conf")).unwrap();
        fs::write(dir.path().join(".pefs.db"), b"verifier").unwrap();
        for name in ["open", "mount"] {
            let result = route(&[name, path, "view"]);
            if !cfg!(target_os = "freebsd") {
                assert!(result.is_err());
                continue;
            }
            let Route::Storage(CommandAction::Mount(mut mount)) = result.unwrap() else {
                panic!("Expected a native mount");
            };
            assert_eq!(mount.volume_type, VolumeType::Pefs);
            assert_eq!(mount.privilege_mode, PrivilegeMode::Privileged);
            assert!(!mount.open_only);
            assert!(!request_requires_user_session(&CommandAction::Mount(mount.clone())).unwrap());
            // A helper may receive an unresolved Auto command directly.
            mount.volume_type = VolumeType::Auto;
            let auto = CommandAction::Mount(mount);
            assert!(!request_requires_user_session(&auto).unwrap());
            assert!(route(&[name, "--no-mount", path]).is_err());
            let conflict = dir.path().join("cryfs.config");
            fs::write(&conflict, b"{}").unwrap();
            assert!(route(&[name, path, "view"]).is_err());
            assert!(request_requires_user_session(&auto).is_err());
            fs::remove_file(conflict).unwrap();
        }
    }

    #[test]
    fn authority_selection_is_lazy_and_least_privileged() {
        use vault_modes::preferred_file_mode;
        for method in [VolumeType::Luks1, VolumeType::Luks, VolumeType::Apple] {
            assert_eq!(preferred_file_mode(method, || panic!("ineligible probe")), PrivilegeMode::Privileged);
        }
        #[cfg(target_os = "linux")]
        {
            assert_eq!(preferred_file_mode(VolumeType::Veracrypt, || true), PrivilegeMode::Unprivileged);
            assert_eq!(preferred_file_mode(VolumeType::Veracrypt, || false), PrivilegeMode::Privileged);
        }
    }
    #[test]
    #[cfg(target_os = "linux")]
    fn helper_rechecks_file_identity_across_aliases_before_unlock() {
        let dir = crate::temporary_fixture().unwrap();
        let source = dir.path().join("vault");
        let alias = dir.path().join("alias");
        fs::write(&source, b"LUKS\xba\xbe\0\x02").unwrap();
        std::os::unix::fs::symlink(&source, &alias).unwrap();
        let Route::Storage(request) = route(&["open", "--no-mount", alias.to_str().unwrap()]).unwrap() else {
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
    fn storage_and_file_actions_are_distinct() {
        let dir = crate::temporary_fixture().unwrap();
        let file = dir.path().join("container");
        let path = file.to_str().unwrap();
        assert!(matches!(route(&["create", "--size", "64MiB", path]).unwrap(),
            Route::Storage(CommandAction::Create(_))));
        fs::write(path, b"LUKS\xba\xbe\0\x01").unwrap();
        assert!(matches!(route(&["open", "--no-mount", path]).unwrap(),
            Route::Storage(CommandAction::Mount(c)) if c.open_only && c.volume_type == VolumeType::Luks1));
        assert!(matches!(route(&["mount", path, "mnt"]).unwrap(),
            Route::Storage(CommandAction::Mount(c)) if !c.open_only));
        assert!(route(&["mount", path]).is_err());
        assert!(route(&["open", "--method", "luks2", path, "mnt"]).is_err());
        assert!(route(&["decrypt", path, "mnt"]).is_err());
        assert!(route(&["decrypt", dir.path().to_str().unwrap(), "mnt"]).is_err());
        fs::write(path, b"age-encryption.org/v1\n").unwrap();
        assert!(matches!(route(&["decrypt", path, "output"]).unwrap(), Route::File(FileBackend::Age)));
        fs::write(path, b"unidentified").unwrap();
        assert!(route(&["open", "--no-mount", path]).is_err());
    }
}
