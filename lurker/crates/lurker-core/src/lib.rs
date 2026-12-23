pub mod actions;
pub mod vault_modes;
mod api;
#[cfg(any(
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod bsd;
mod credentials;
mod error;
pub mod file_crypto;
mod filesystem_choices;
mod folder;
#[cfg(target_os = "linux")]
mod keyslots;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod linux_loop;
#[cfg(target_os = "linux")]
mod linux_source;
#[cfg(target_os = "macos")]
mod macos;
mod model;
#[cfg(any(
    target_os = "linux",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod new_filesystem;
mod output;
mod paths;
pub use paths::{runtime as runtime_directory, temporary_directory, temporary_fixture};
mod session;
mod tracking;
pub use tracking::{native_sources, sessions, SessionUpdate};
use std::path::PathBuf;
pub use session::{SessionCommand, SessionOperation};
mod sha256;
pub mod shredder;
mod size;
#[cfg(target_os = "linux")]
mod system;
mod trust;
#[cfg(target_os = "linux")]
mod userspace;
mod workflow;

pub use api::{
    ActiveVolume, CloseScope, CommandAction, CreateCommand, CreateFilesystem, KeyslotOperation, KeyslotsCommand,
    MountCommand, NativeVolumeListResponse, OperationResponse, SystemProbe, ToolStatus, UnmountCommand,
};
pub use credentials::{generate_keyfile, generate_passphrase};
pub use error::{AppError, AppResult};
#[doc(hidden)]
#[cfg(target_os = "linux")]
pub use linux_loop::serve_loop_lease;
pub use model::{
    ColorMode, CreateCipher, PrivilegeMode, ResolvedTargetKind, SourceKind, VolumeType,
};
pub use output::{Output, OutputBuffer, OutputEntry, OutputLevel};
#[cfg(target_os = "linux")]
pub use userspace::unprivileged_veracrypt_readiness;

pub use trust::{trusted_privileged_executable, trusted_system_executable};
#[cfg(not(target_os = "macos"))]
pub use trust::trusted_privileged_storage_source;

#[cfg(target_os = "linux")]
use crate::linux::{canonical_device_path, read_mountinfo};
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(target_os = "linux")]
use std::path::Path;

pub fn run(command: CommandAction, output: Output) -> AppResult<()> {
    run_observed(command, output, |update| update.apply())
}

pub fn run_observed(command: CommandAction, output: Output, observe: impl FnOnce(SessionUpdate)) -> AppResult<()> {
    #[cfg(target_os = "macos")]
    let command = macos::resolve_device(command)?;
    let source = match &command {
        CommandAction::Mount(c) => {
            if !c.open_only && !c.volume_type.is_directory() && !c.source.is_dir() {
                if let Some(row) = tracking::source_row(&c.source) {
                    validate_request(&command)?;
                    if c.privilege_mode != row.privilege_mode
                        || (c.volume_type != VolumeType::Auto && actions::method_name(c.volume_type) != row.method)
                        || !c.peer_sources.is_empty() || c.allow_degraded
                    {
                        return Err(AppError::new("The request does not match the open vault."));
                    }
                    #[cfg(target_os="linux")]
                    if let Some(tag) = &c.tag {
                        if linux::mapper_name_for_tag(tag)? != row.mapper_name {
                            return Err(AppError::new("Tag does not match the open vault."));
                        }
                    }
                    let point = std::path::absolute(&c.mountpoint).map_err(|e|AppError::io("Resolve mountpoint",e))?;
                    SessionCommand {session:row, operation: SessionOperation::Mount(point)}.run(output)?;
                    return Ok(());
                }
            }
            Some(c.source.clone())
        }
        _ => None,
    };
    let closing = matches!(command, CommandAction::Unmount(_));
    let result = run_storage(command, output);
    let update = match source {
        Some(source) if result.is_ok() => tracking::source_row(&source).map(SessionUpdate::Opened),
        // A worker can report a failed flush after storage has already closed.
        None if closing => tracking::after_close(),
        _ => None,
    };
    if let Some(update) = update {
        observe(update);
    }
    result
}

fn run_storage(command: CommandAction, output: Output) -> AppResult<()> {
    validate_platform(&command)?;
    credentials::validate_request(&command)?;
    if !native_directory_request(&command) && folder::handles(&command)? {
        if matches!(&command, CommandAction::Unmount(c) if c.scope == CloseScope::Vault) {
            return Err(AppError::new("Use unmount for an encrypted directory."));
        }
        return folder::run(command, output);
    }
    if let CommandAction::Unmount(c) = &command {
        if c.scope == CloseScope::Unmount && !c.volume_type.is_directory() {
            let session = c.mounted_session(list_active_volumes()?)?;
            return SessionCommand { session, operation: SessionOperation::Unmount }.run(output);
        }
        if c.scope == CloseScope::Vault && c.target.is_dir() {
            // A former mountpoint must never select a stale journal entry.
            c.mounted_session(list_active_volumes()?)?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        macos::run(command, output)
    }
    #[cfg(target_os = "linux")]
    {
        if command.privilege_mode() == PrivilegeMode::Unprivileged {
            return userspace::run(command, output);
        }
        validate_request(&command)?;
        workflow::run(command, output)
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        bsd::run(command, output)
    }
}

/// Close a configured encrypted source through the normal teardown path.
#[cfg(not(target_os = "macos"))]
pub fn run_configured_close(command: UnmountCommand, output: Output, observe: impl FnOnce(SessionUpdate)) -> AppResult<()> {
    let result = close_source(command, output);
    if let Some(update) = tracking::after_close() {
        observe(update);
    }
    result
}

#[cfg(not(target_os = "macos"))]
fn close_source(command: UnmountCommand, output: Output) -> AppResult<()> {
    if !command.volume_type.is_directory() {
        #[cfg(target_os = "linux")]
        if command.privilege_mode == PrivilegeMode::Unprivileged {
            return userspace::unmount_source(command, output);
        }
        return run_storage(CommandAction::Unmount(command), output);
    }
    #[cfg(target_os = "freebsd")]
    if command.volume_type == VolumeType::Pefs {
        return bsd::unmount_source(command, output);
    }
    folder::unmount_source(command, output)
}

/// Directory engines normally remain in the login user's session even when
/// an older frontend requests privileged mode. PEFS and OpenBSD CryFS require
/// native authorization; OpenBSD CryFS then limits root identity to its mount
/// acquisition while ordinary vault I/O runs as the invoking account.
/// DragonFly CryFS runs its trusted engine as root with the upstream allocator.
pub fn request_requires_user_session(command: &CommandAction) -> AppResult<bool> {
    #[cfg(target_os = "dragonfly")]
    {
        if command.volume_type() == VolumeType::Cryfs { return Ok(false); }
        if matches!(command.volume_type(), VolumeType::Gocryptfs | VolumeType::Cryptomator) {
            return Ok(matches!(command, CommandAction::Create(_)));
        }
        if command.volume_type() == VolumeType::Auto {
            match command {
                CommandAction::Unmount(_) => return Ok(false),
                CommandAction::Mount(c) if c.source.is_dir()
                    && matches!(folder::detect_type(&c.source)?, VolumeType::Gocryptfs | VolumeType::Cryfs | VolumeType::Cryptomator) => return Ok(false),
                _ => (),
            }
        }
    }
    #[cfg(target_os = "openbsd")]
    {
        if command.volume_type() == VolumeType::Cryfs { return Ok(false); }
        if command.volume_type() == VolumeType::Auto {
            match command {
                CommandAction::Unmount(_) => return Ok(false),
                CommandAction::Mount(c) if c.source.is_dir()
                    && folder::detect_type(&c.source)? == VolumeType::Cryfs => return Ok(false),
                _ => (),
            }
        }
    }
    if native_directory_request(command) {
        return Ok(false);
    }
    folder::handles(command)
}

/// Negotiate the macOS Cryptomator mountpoint fence before sending secrets.
/// Auto is deliberately conservative: paths/formats may change before helper
/// execution, and an older helper cannot be trusted to detect a fenced vault.
pub fn request_requires_cryptomator_fence(command: &CommandAction) -> AppResult<bool> {
    Ok(folder::requires_fence_protocol(command.volume_type(), cfg!(target_os = "macos")))
}

/// An older helper must not use generic unmount/signals for a FreeBSD managed
/// Cryptomator session. Fence Auto requests before format/session detection too.
pub fn request_requires_cryptomator_managed_close(command: &CommandAction) -> bool {
    folder::requires_managed_protocol(command.volume_type(), cfg!(target_os = "freebsd"))
}

/// Native FreeBSD mounts may select the external XFS/Btrfs guardian only after
/// decryption. Fence explicit native and Auto open/close before sending secrets.
pub fn request_requires_freebsd_native_guardian(command: &CommandAction) -> bool {
    if !cfg!(target_os = "freebsd") {
        return false;
    }
    match command {
        CommandAction::Create(c) => {
            matches!(
                c.volume_type,
                VolumeType::Geli | VolumeType::Veracrypt | VolumeType::Auto
            ) && matches!(
                c.filesystem,
                Some(CreateFilesystem::Xfs | CreateFilesystem::Btrfs)
            )
        }
        CommandAction::Mount(_) | CommandAction::Unmount(_) => matches!(
            command.volume_type(),
            VolumeType::Geli | VolumeType::Veracrypt | VolumeType::Auto
        ),
        CommandAction::Keyslots(_) => false,
    }
}

/// An Auto/VC request may discover a native guardian-owned filesystem. Require
/// the matching helper before secrets or operations, including owned close.
pub fn request_requires_macos_native_guardian(command: &CommandAction) -> bool {
    cfg!(target_os = "macos")
        && matches!(command.volume_type(), VolumeType::Auto | VolumeType::Veracrypt)
}

fn native_directory_request(command: &CommandAction) -> bool {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        bsd::handles_directory(command)
    }
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = command;
        false
    }
}

fn validate_platform(command: &CommandAction) -> AppResult<()> {
    if command.privilege_mode() == PrivilegeMode::Unprivileged && !command.volume_type().is_directory() {
        if effective_uid() == 0 {
            return Err(AppError::new("Unprivileged mode must run as your login user, without sudo."));
        }
        if matches!(command,CommandAction::Create(c) if c.source_kind != SourceKind::File) {
            return Err(AppError::new("Unprivileged mode supports regular file vaults only."));
        }
        if vault_modes::eligible(std::env::consts::OS, command.volume_type()) {
            let (action, fs) = match command {
                CommandAction::Create(c) => (actions::Action::Create,c.filesystem),
                CommandAction::Mount(c) => (if c.open_only { actions::Action::Open } else { actions::Action::Mount },None),
                CommandAction::Unmount(_) => (actions::Action::Unmount,None),
                CommandAction::Keyslots(_) => return Err(AppError::new("LUKS keyslot management requires Privileged mode.")),
            };
            vault_modes::admit(action,command.volume_type(),command.privilege_mode(),fs)?;
        }
        #[cfg(target_os = "linux")]
        if command.volume_type() != VolumeType::Auto || !folder::handles(command)? {
            userspace::validate_command(command)?;
        }
        #[cfg(target_os = "macos")]
        if !matches!(command,
            CommandAction::Create(c) if c.volume_type == VolumeType::Veracrypt && c.source_kind == SourceKind::File
        ) && !matches!(command,
            CommandAction::Mount(c) if c.volume_type == VolumeType::Veracrypt && c.source.is_file()
        ) && !matches!(command, CommandAction::Unmount(c) if matches!(c.volume_type, VolumeType::Veracrypt | VolumeType::Auto)) {
            return Err(AppError::new("macOS login-user mode requires a VeraCrypt file vault."));
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if !matches!(command.volume_type(), VolumeType::Auto) || !folder::handles(command)? {
            return Err(AppError::new("No qualified login-user file provider on this platform."));
        }
    }
    if let CommandAction::Unmount(close) = command {
        if close.assert_file_vault && ((close.volume_type != VolumeType::Auto
            && !vault_modes::eligible(std::env::consts::OS, close.volume_type))
            || folder::handles(command)?)
        {
            return Err(AppError::new("Mode assertion requires a regular-file vault session."));
        }
    }
    if command.privilege_mode() == PrivilegeMode::Unknown {
        return Err(AppError::new("Unknown session authority cannot authorize a command."));
    }
    if let CommandAction::Mount(c) = command {
        if c.file_identity.is_some() {
            c.check_file_identity(&c.source.metadata().map_err(|e| AppError::io("Inspect selected vault", e))?)?;
        }
        if c.open_only != c.mountpoint.as_os_str().is_empty() || (c.open_only && (c.volume_type.is_directory() || c.source.is_dir())) {
            return Err(AppError::new("Open requires a vault and no mountpoint. Mount requires a mountpoint."));
        }
    }
    command.validate_raid1c_options(std::env::consts::OS)?;
    if let CommandAction::Create(create) = command {
        create.validate_filesystem(std::env::consts::OS)?;
    }
    let backend = command.volume_type();
    if !backend.supports_platform(std::env::consts::OS) {
        return Err(AppError::new(format!(
            "Backend {backend} is not supported on {}.",
            std::env::consts::OS
        )));
    }
    Ok(())
}

/// Called before a desktop helper elevates, so a privileged request cannot
/// overwrite a container already served by the login user's userspace backend.
pub fn validate_request(command: &CommandAction) -> AppResult<()> {
    validate_platform(command)?;
    credentials::validate_request(command)?;
    #[cfg(target_os = "linux")]
    if command.privilege_mode() == PrivilegeMode::Privileged {
        userspace::check_privileged_conflicts(command)?;
    }
    Ok(())
}

pub fn run_buffered(command: CommandAction) -> OperationResponse {
    let (output, buffer) = Output::buffered();
    let mut session_update = None;
    let result = run_observed(command, output, |update| {
        if serde_json::to_value(&update).is_ok() {
            session_update = Some(update);
        }
    });
    let mut logs = buffer.entries();
    let error = result.err().map(|e| e.message);
    if let Some(message) = &error {
        logs.push(OutputEntry::error(message.clone()));
    }
    OperationResponse { session_update, ok: error.is_none(), logs, error }
}

pub fn probe_system() -> AppResult<SystemProbe> {
    #[cfg(target_os = "macos")]
    {
        let mut probe = macos::probe_system()?;
        probe.tools.extend(folder::tool_statuses());
        Ok(probe)
    }
    #[cfg(target_os = "linux")]
    {
        let mut probe = system::probe_system()?;
        probe.tools.extend(folder::tool_statuses());
        Ok(probe)
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let mut probe = bsd::probe_system()?;
        probe.tools.extend(folder::tool_statuses());
        Ok(probe)
    }
}

/// Read the private BSD native namespace after helper authorization. Do not
/// inspect root's unrelated directory sessions while serving a login user.
pub fn list_native_active_volumes(selected: &[PathBuf]) -> AppResult<Vec<ActiveVolume>> {
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        if effective_uid() != 0 {
            return Err(AppError::new(
                "Native volume listing requires administrator authorization.",
            ));
        }
        let mut volumes = bsd::selected_volumes(selected)?;
        #[cfg(any(target_os = "openbsd", target_os = "dragonfly"))]
        volumes.extend(folder::selected_volumes(selected)?);
        Ok(volumes)
    }
    #[cfg(not(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    )))]
    {
        let _ = selected;
        Err(AppError::new(
            "Authorized native listing is supported on BSD only.",
        ))
    }
}

pub fn list_active_volumes() -> AppResult<Vec<ActiveVolume>> {
    selected_volumes(&[])
}

fn selected_volumes(selected: &[PathBuf]) -> AppResult<Vec<ActiveVolume>> {
    #[cfg(target_os = "macos")]
    {
        let mut volumes = macos::selected_volumes(selected)?;
        volumes.extend(folder::selected_volumes(selected)?);
        Ok(volumes)
    }
    #[cfg(target_os = "linux")]
    {
        list_linux_volumes(selected)
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        let mut volumes = bsd::selected_volumes(selected)?;
        volumes.extend(folder::selected_volumes(selected)?);
        Ok(volumes)
    }
}

#[cfg(target_os = "linux")]
fn list_linux_volumes(selected: &[PathBuf]) -> AppResult<Vec<ActiveVolume>> {
    let mounts = read_mountinfo()?;
    let mut volumes = userspace::selected_volumes(selected)?;
    volumes.extend(folder::selected_volumes(selected)?);
    let entries = match fs::read_dir("/dev/mapper") {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(volumes),
        Err(err) => return Err(AppError::io("Failed to inspect /dev/mapper", err)),
    };
    for entry in entries {
        let entry = entry.map_err(|err| AppError::io("Failed to inspect /dev/mapper", err))?;
        let path = entry.path();
        if (!selected.is_empty() && !selected.contains(&path)) || path == Path::new("/dev/mapper/control") {
            continue;
        }

        let Some(mapper_name) = path.file_name().and_then(|value| value.to_str()) else {
            continue;
        };
        if !mapper_name.starts_with("lurker_") {
            continue;
        }

        let canonical_mapper = canonical_device_path(&path);
        let mount = mounts.iter().find(|mount| {
            mount.source.as_ref().is_some_and(|source| {
                if mount.fs_type == "zfs" {
                    source == Path::new(mapper_name)
                } else {
                    source.is_absolute() && canonical_device_path(source) == canonical_mapper
                }
            })
        });

        let (backend, source_path, method, suspended) = match linux::mapper_session(&path) {
            Some((backend, source, method, suspended)) => (Some(backend.to_owned()), source, method, suspended),
            None => (None, None, "unknown", false),
        };
        volumes.push(ActiveVolume {
            method: method.into(),
            suspended,
            privilege_mode: if backend.is_some() { PrivilegeMode::Privileged } else { PrivilegeMode::Unknown },
            backend,
            source_path,
            readonly: mount.is_some_and(|m| m.readonly),
            mapper_name: mapper_name.to_string(),
            mapper_path: path,
            mountpoint: mount.map(|item| item.mount_point.clone()),
            filesystem_type: mount.map(|item| item.fs_type.clone()),
        });
    }

    volumes.sort_by(|left, right| left.mapper_name.cmp(&right.mapper_name));
    Ok(volumes)
}

#[cfg(not(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "netbsd",
    target_os = "openbsd"
)))]
compile_error!("Lurker supports Linux, macOS, FreeBSD, DragonFly BSD, NetBSD and OpenBSD.");

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid has no arguments or preconditions.
    unsafe { libc::geteuid() }
}

/// Internal frontend entry point for the platform directory backend monitor.
pub fn run_folder_supervisor_if_requested() -> Option<i32> {
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    ))]
    {
        folder::run_supervisor_if_requested()
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "dragonfly"
    )))]
    {
        None
    }
}

/// Internal frontend entry point for an optional macOS filesystem VM monitor.
pub fn run_macos_filesystem_supervisor_if_requested() -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        macos::run_filesystem_supervisor_if_requested()
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

#[cfg(all(test, target_os = "openbsd"))]
mod openbsd_directory_policy_tests {
    use super::*;
    #[test]
    fn automatic_directory_authorization_is_exclusive_to_actual_cryfs() {
        let root = crate::temporary_fixture().unwrap();
        let command = CommandAction::Mount(MountCommand {
            file_identity: None,
            open_only: false,
            privilege_mode: PrivilegeMode::Privileged,
            source: root.path().to_owned(), peer_sources: Vec::new(), allow_degraded: false,
            mountpoint: root.path().join("mount"), tag: None, volume_type: VolumeType::Auto,
            passphrase: None, keyfile: None, readonly: false,
        });
        for (marker, authorized) in [("cryfs.config", true), ("vault.cryptomator", false), ("gocryptfs.conf", false)] {
            let path = root.path().join(marker); std::fs::write(&path, b"{}").unwrap();
            assert_eq!(request_requires_user_session(&command).unwrap(), !authorized, "{marker}");
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[cfg(test)]
mod access_tests {
    use super::*;
    #[test]
    fn missing_mountpoint_never_implies_open() {
        let mut mount: MountCommand = serde_json::from_str(
            r#"{"source":"container","mountpoint":"","tag":null,"volume_type":"auto","passphrase":null}"#,
        ).unwrap();
        assert!(validate_platform(&CommandAction::Mount(mount.clone())).is_err());
        mount.open_only = true;
        assert!(validate_platform(&CommandAction::Mount(mount.clone())).is_ok());
        mount.mountpoint = "mnt".into();
        assert!(validate_platform(&CommandAction::Mount(mount)).is_err());
    }
}
