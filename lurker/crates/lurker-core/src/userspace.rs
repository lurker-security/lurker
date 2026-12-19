//! Linux file containers served by private crypto and separately installed host filesystem processes.
//! No command in this module invokes sudo, pkexec, mount, loop, or device-mapper.
mod luks;
mod staging;
use crate::credentials::prompt_passphrase;
use zeroize::Zeroizing;
use crate::linux::{absolute_path, read_mountinfo, MountInfo};
use crate::{
    ActiveVolume, AppError, AppResult, CommandAction, CreateCommand, MountCommand, Output,
    PrivilegeMode, SourceKind, UnmountCommand, VolumeType,
};
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{IsTerminal, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CRYPTO_HELPER_VERSION: &str = "lurker-userspace-4";
const LUKS_HELPER_VERSION: &str = "lurker-luks-2";
const FILESYSTEM_HELPER_VERSION: &str = "lurker-userspace-5";
const READY_TIMEOUT: Duration = Duration::from_secs(45);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Session {
    version: u32,
    #[serde(default)]
    provider: Provider,
    #[serde(default)]
    crypto_process: Option<ProcessIdentity>,
    #[serde(default)]
    owner_uid: Option<u32>,
    source: PathBuf,
    source_device: u64,
    source_inode: u64,
    mountpoint: PathBuf,
    created_mountpoint: bool,
    raw_mount_id: Option<u64>,
    filesystem_mount_id: Option<u64>,
    filesystem: Option<String>,
    readonly: bool,
    process: Option<ProcessIdentity>,
}

/// The original schema had only one provider. Only legacy v1 records may
/// omit the provider and owner. A new transport gets a distinct path and ABI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Provider {
    #[default]
    Veracrypt4,
    Luks1V1,
    Luks2V1,
}

impl Provider {
    fn for_method(kind: VolumeType) -> AppResult<Self> {
        match kind {
            VolumeType::Veracrypt => Ok(Self::Veracrypt4),
            VolumeType::Luks1 => Ok(Self::Luks1V1),
            VolumeType::Luks => Ok(Self::Luks2V1),
            _ => Err(AppError::new("Choose a file vault provider.")),
        }
    }

    fn method(self) -> VolumeType {
        match self {
            Self::Veracrypt4 => VolumeType::Veracrypt,
            Self::Luks1V1 => VolumeType::Luks1,
            Self::Luks2V1 => VolumeType::Luks,
        }
    }

    fn raw(self, dir: &Path) -> PathBuf {
        dir.join(match self {
            Self::Veracrypt4 => "raw/.veracrypt_aux_mnt1/volume",
            Self::Luks1V1 | Self::Luks2V1 => "raw/volume",
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ProcessIdentity {
    pid: u32,
    start_time: u64,
}

struct Runtime {
    path: PathBuf,
    _lock: File,
}

struct Tools {
    crypto: PathBuf,
    filesystem: PathBuf,
    fusermount: PathBuf,
}

pub fn run(command: CommandAction, output: Output) -> AppResult<()> {
    run_inner(command, output, false)
}

pub(crate) fn unmount_source(command: UnmountCommand, output: Output) -> AppResult<()> {
    run_inner(CommandAction::Unmount(command), output, true)
}

fn run_inner(command: CommandAction, output: Output, source_only: bool) -> AppResult<()> {
    if crate::effective_uid() == 0 {
        return Err(AppError::new(
            "Unprivileged mode must run as your login user, without sudo.",
        ));
    }
    validate_command(&command)?;
    let runtime = Runtime::lock()?;
    let tools = Tools::for_operation(
        command.volume_type(),
        !matches!(command, CommandAction::Unmount(_)),
        !matches!(&command, CommandAction::Mount(c) if c.open_only),
    )?;
    match command {
        CommandAction::Create(c) => create(&runtime, &tools, c, output),
        CommandAction::Mount(c) => mount(&runtime, &tools, c, output),
        CommandAction::Unmount(c) => unmount(&runtime, &tools, c, output, source_only),
        CommandAction::Keyslots(_) => Err(AppError::new(
            "LUKS keyslot management requires Privileged mode.",
        )),
    }
}

pub(crate) fn validate_command(command: &CommandAction) -> AppResult<()> {
    let (kind, tag) = match command {
        CommandAction::Create(c) => {
            if c.source_kind != SourceKind::File {
                return Err(AppError::new("Unprivileged mode supports file containers only. Use Privileged for disks and partitions."));
            }
            (c.volume_type, None)
        }
        CommandAction::Mount(c) => (c.volume_type, c.tag.as_deref()),
        CommandAction::Unmount(c) => (c.volume_type, c.tag.as_deref()),
        CommandAction::Keyslots(_) => {
            return Err(AppError::new(
                "LUKS keyslot management requires Privileged mode.",
            ))
        }
    };
    if !matches!(kind, VolumeType::Veracrypt | VolumeType::Luks | VolumeType::Luks1 | VolumeType::Auto)
        || (kind == VolumeType::Auto && !matches!(command, CommandAction::Unmount(_)))
    {
        return Err(AppError::new(
            "Unprivileged mode requires a supported LUKS or VeraCrypt file vault.",
        ));
    }
    if tag.is_some() {
        return Err(AppError::new(
            "Tags require a privileged Linux LUKS mapping.",
        ));
    }
    // The helper's source_kind is a claim. Refuse ineligible requests before
    // inspecting credentials. Keep the identity checks at dispatch as well.
    let invalid = || AppError::new("Unprivileged mode requires a regular file vault.");
    match command {
        CommandAction::Create(c) => match fs::symlink_metadata(expand(&c.target)?) {
            Ok(info) if !info.is_file() => return Err(invalid()),
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(AppError::io("Inspect the vault destination", e));
            }
            _ => (),
        },
        CommandAction::Mount(c) if !expand(&c.source)?.is_file() => return Err(invalid()),
        _ => (),
    }
    Ok(())
}

fn secure_directory(path: &Path) -> AppResult<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(AppError::io(
                format!("Failed to create {}", path.display()),
                e,
            ))
        }
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|e| AppError::io("Failed to inspect userspace state directory", e))?;
    if !metadata.is_dir()
        || metadata.uid() != crate::effective_uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(AppError::new(format!(
            "Userspace state directory must be a private directory owned by you: {}",
            path.display()
        )));
    }
    Ok(())
}

fn runtime_path() -> AppResult<PathBuf> {
    let parent = if let Some(path) = std::env::var_os("XDG_RUNTIME_DIR") {
        let path = PathBuf::from(path);
        let m = fs::symlink_metadata(&path)
            .map_err(|e| AppError::io("Failed to inspect XDG_RUNTIME_DIR", e))?;
        if !m.is_dir() || m.uid() != crate::effective_uid() || m.mode() & 0o077 != 0 {
            return Err(AppError::new(
                "XDG_RUNTIME_DIR must be a private directory owned by you.",
            ));
        }
        path
    } else {
        std::env::temp_dir()
    };
    Ok(parent.join(format!("lurker-userspace-{}", crate::effective_uid())))
}

impl Runtime {
    fn lock() -> AppResult<Self> {
        let path = runtime_path()?;
        secure_directory(&path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path.join("operation.lock"))
            .map_err(|e| AppError::io("Failed to open userspace operation lock", e))?;
        // SAFETY: flock operates on this live descriptor; it is released on close.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(AppError::new(
                "Another unprivileged operation is in progress. Wait for it to finish.",
            ));
        }
        Ok(Self { path, _lock: lock })
    }

    fn sessions(&self) -> AppResult<Vec<(PathBuf, Session)>> {
        sessions_in(&self.path)
    }

    fn reserve(
        &self,
        source: &Path,
        destination: Option<(&Path, bool)>,
        readonly: bool,
        provider: Provider,
    ) -> AppResult<(PathBuf, Session)> {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = self
            .path
            .join(format!("volume-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(|e| AppError::io("Failed to reserve userspace session", e))?;
        secure_directory(&dir.join("raw"))?;
        // FUSE may only be allowed in the login runtime. Keep the temporary
        // initialization mount here too, separate from ciphertext staging.
        let (mountpoint, created_mountpoint) = match destination {
            Some((path, created)) => (path.to_owned(), created),
            None => {
                let private = dir.join("filesystem");
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&private)
                    .map_err(|e| AppError::io("Failed to reserve initial filesystem mount", e))?;
                (private, true)
            }
        };
        let metadata =
            fs::metadata(source).map_err(|e| AppError::io("Failed to inspect container", e))?;
        let session = Session {
            version: 2,
            provider,
            crypto_process: None,
            owner_uid: Some(crate::effective_uid()),
            source: source.into(),
            source_device: metadata.dev(),
            source_inode: metadata.ino(),
            mountpoint,
            created_mountpoint,
            raw_mount_id: None,
            filesystem_mount_id: None,
            filesystem: None,
            readonly,
            process: None,
        };
        save_session(&dir, &session)?;
        Ok((dir, session))
    }
}

fn sessions_in(path: &Path) -> AppResult<Vec<(PathBuf, Session)>> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(AppError::io("Failed to list userspace sessions", e)),
    };
    let mut sessions = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| AppError::io("Failed to list userspace sessions", e))?;
        if !entry.file_name().to_string_lossy().starts_with("volume-") {
            continue;
        }
        let dir = entry.path();
        let metadata =
            fs::symlink_metadata(&dir).map_err(|e| AppError::io("Failed to inspect session", e))?;
        if !metadata.is_dir()
            || metadata.uid() != crate::effective_uid()
            || metadata.mode() & 0o077 != 0
        {
            continue;
        }
        let record = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join("session.json"));
        let record = match record {
            Ok(record) => record,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(AppError::io("Failed to open userspace session", e)),
        };
        sessions.push((dir, read_session(record)?));
    }
    Ok(sessions)
}

fn read_session(record: File) -> AppResult<Session> {
    const LIMIT: u64 = 65_536;
    let invalid = || AppError::new("Invalid or unsupported login-user session record.");
    let meta = record.metadata().map_err(|_| invalid())?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0
        || meta.uid() != crate::effective_uid() || meta.len() > LIMIT {
        return Err(invalid());
    }
    let mut bytes = Vec::new();
    record.take(LIMIT + 1).read_to_end(&mut bytes).map_err(|_| invalid())?;
    if bytes.len() as u64 != meta.len() { return Err(invalid()); }
    // Decode the typed record first so duplicate keys and unknown fields fail.
    let s: Session = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    let encoded: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
    match s.version {
        1 if s.provider == Provider::Veracrypt4 && s.owner_uid.is_none()
            && s.crypto_process.is_none() => {}
        2 if encoded.get("provider").is_some() && s.owner_uid == Some(crate::effective_uid())
            && (s.provider != Provider::Veracrypt4 || s.crypto_process.is_none())
            && (s.provider == Provider::Veracrypt4 || s.raw_mount_id.is_none() || s.crypto_process.is_some()) => {}
        _ => return Err(invalid()),
    }
    Ok(s)
}

fn save_session(dir: &Path, session: &Session) -> AppResult<()> {
    let bytes = serde_json::to_vec(session)
        .map_err(|e| AppError::new(format!("Failed to encode userspace session: {e}")))?;
    // Never truncate a pre-existing name (including a hard link). A durable
    // rename requires syncing both the contents and the directory entry.
    let mut file = tempfile::NamedTempFile::new_in(dir)
        .map_err(|e| AppError::io("Reserve private session journal", e))?;
    file.write_all(&bytes)
        .and_then(|_| file.as_file().sync_all())
        .map_err(|e| AppError::io("Failed to sync userspace session", e))?;
    file.persist(dir.join("session.json"))
        .map_err(|e| AppError::io("Failed to publish userspace session", e.error))?;
    File::open(dir).and_then(|d| d.sync_all())
        .map_err(|e| AppError::io("Failed to sync session directory", e))
}

fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}

pub(crate) fn find_program(name: &str) -> AppResult<PathBuf> {
    find_program_with_path(name, std::env::var_os("PATH"))
}

fn find_program_with_path(name: &str, path: Option<OsString>) -> AppResult<PathBuf> {
    path.into_iter()
        .flat_map(|p| std::env::split_paths(&p).collect::<Vec<_>>())
        // Debian-style login PATHs omit sbin, but formatting our own FUSE
        // image is unprivileged. Find the declared host formatter there too.
        .chain(["/usr/bin", "/bin", "/usr/sbin", "/sbin"].map(PathBuf::from))
        .map(|p| p.join(name))
        .find(|p| executable(p))
        .ok_or_else(|| AppError::new(format!("Required command not found: {name}")))
}

#[cfg(test)]
mod program_lookup_tests {
    use super::*;

    #[test]
    fn initialization_reserves_private_runtime_mounts_separate_from_ciphertext() {
        let root = tempfile::tempdir().unwrap();
        let source = root.path().join("staging");
        let runtime = Runtime {
            path: root.path().join("runtime"),
            _lock: File::create(&source).unwrap(),
        };
        secure_directory(&runtime.path).unwrap();
        for provider in [Provider::Veracrypt4, Provider::Luks1V1, Provider::Luks2V1] {
            let (dir, session) = runtime.reserve(&source, None, false, provider).unwrap();
            assert_eq!(dir.parent(), Some(runtime.path.as_path()));
            assert_eq!(session.mountpoint, dir.join("filesystem"));
            assert!(session.created_mountpoint);
            assert_eq!(session.source, source);
            assert_eq!(fs::symlink_metadata(&session.mountpoint).unwrap().mode(), 0o40700);
            assert!(dir.join("raw").is_dir());
        }
        let target = root.path().join("explicit");
        let (_, session) = runtime.reserve(&source, Some((&target, false)), true, Provider::Luks1V1).unwrap();
        assert_eq!(session.mountpoint, target);
        assert!(!session.created_mountpoint && session.readonly && !target.exists());
    }

    #[test]
    fn system_tools_remain_available_without_a_login_path() {
        let path =
            find_program_with_path("true", Some("/nonexistent/lurker-empty-path".into())).unwrap();
        assert!(path.is_absolute() && executable(&path));
        assert!(find_program_with_path("lurker-nonexistent-system-tool", None).is_err());
    }

    #[test]
    fn unprivileged_lookup_preserves_explicit_path_precedence() {
        let directory =
            std::env::temp_dir().join(format!("lurker-program-lookup-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let program = directory.join("true");
        fs::write(&program, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(
            find_program_with_path("true", Some(directory.clone().into_os_string())).unwrap(),
            program
        );
        fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod split_helper_tests {
    use super::*;

    #[test]
    fn legacy_transport_identity_is_separate_from_luks() {
        let legacy: Session = serde_json::from_str(r#"{"version":1,"source":"source","source_device":1,"source_inode":2,"mountpoint":"mnt","created_mountpoint":false,"readonly":false}"#).unwrap();
        assert_eq!(legacy.provider, Provider::Veracrypt4);
        assert_eq!(legacy.provider.raw(Path::new("s")),Path::new("s/raw/.veracrypt_aux_mnt1/volume"));
        for kind in [VolumeType::Luks,VolumeType::Luks1,VolumeType::Veracrypt] {
            let p = Provider::for_method(kind).unwrap();
            assert_eq!(p.method(),kind);
            assert_eq!(p.raw(Path::new("s")) == Path::new("s/raw/volume"), kind != VolumeType::Veracrypt);
        }
        assert!(Provider::for_method(VolumeType::Auto).is_err());
    }

    #[test]
    fn only_legacy_records_can_infer_a_provider_and_writes_never_follow_links() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session.json");
        let load = || read_session(File::open(&path).unwrap());
        let mut value = serde_json::json!({"version":1,"source":"file","source_device":1,
            "source_inode":2,"mountpoint":"mnt","created_mountpoint":false,"readonly":false});
        fs::write(&path, value.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let mut session = load().unwrap();
        assert_eq!(session.provider, Provider::Veracrypt4);
        value["version"] = 2.into();
        value["owner_uid"] = crate::effective_uid().into();
        fs::write(&path, value.to_string()).unwrap();
        assert!(load().is_err());
        session.version = 2;
        session.owner_uid = Some(crate::effective_uid());
        session.provider = Provider::Luks2V1;
        let other = dir.path().join("other");
        fs::write(&other,b"untouched").unwrap();
        fs::hard_link(&other, dir.path().join("session.tmp")).unwrap();
        save_session(dir.path(), &session).unwrap();
        assert_eq!(fs::read(&other).unwrap(), b"untouched");
        assert_eq!(load().unwrap().provider, Provider::Luks2V1);
        fs::hard_link(&path, dir.path().join("alias")).unwrap();
        assert!(load().is_err());
        save_session(dir.path(), &session).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load().is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, vec![b' '; 65537]).unwrap();
        assert!(load().is_err());
    }

    #[test]
    fn root_is_rejected_before_helper_resolution() {
        assert!(require_login_user(0).is_err());
        assert!(require_login_user(1300).is_ok());
    }

    #[test]
    fn readiness_probes_bound_output_and_reject_old_protocols() {
        let dir = tempfile::tempdir().unwrap();
        let checks = [
            ("printf 'lurker-userspace-4\\n'", CRYPTO_HELPER_VERSION, true),
            ("printf 'lurker-userspace-3\\n'", CRYPTO_HELPER_VERSION, false),
            ("exec /bin/sleep 10", CRYPTO_HELPER_VERSION, false),
            ("while :; do printf xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done", CRYPTO_HELPER_VERSION, false),
            ("printf 'lurker-userspace-4\\n'", FILESYSTEM_HELPER_VERSION, false),
            ("printf 'lurker-userspace-5\\n'", FILESYSTEM_HELPER_VERSION, true),
            ("printf 'lurker-userspace-5\\n'", CRYPTO_HELPER_VERSION, false),
            ("printf 'lurker-luks-1\\n'", LUKS_HELPER_VERSION, false),
            ("printf 'lurker-luks-2\\n'", LUKS_HELPER_VERSION, true),
            ("printf 'lurker-luks-2\\nextra\\n'", LUKS_HELPER_VERSION, false),
        ];
        for (index, (body, protocol, valid)) in checks.into_iter().enumerate() {
            let path = dir.path().join(format!("probe-{index}"));
            fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
            let result = probe_helper(&path, protocol);
            if valid {
                result.unwrap_or_else(|e| panic!("{protocol} probe {index} failed: {}", e.message));
            } else {
                let message = result.unwrap_err().message;
                assert!(message.contains(protocol), "{message}");
            }
        }
    }

    #[test]
    fn independent_overrides_and_legacy_layout_are_login_user_inputs() {
        let directory =
            std::env::temp_dir().join(format!("lurker-split-helpers-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        for name in ["lurker-veracrypt", "lurker-fs", "external-fs"] {
            fs::write(directory.join(name), b"#!/bin/sh\nexit 0\n").unwrap();
            fs::set_permissions(directory.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let crypto_dirs = [directory.clone()];
        assert_eq!(crypto_path(&crypto_dirs).unwrap(), directory.join("lurker-veracrypt"));
        let (crypto, filesystem) =
            helper_paths(&crypto_dirs, Some(directory.join("external-fs")), None, &[]).unwrap();
        assert_eq!(crypto, directory.join("lurker-veracrypt"));
        assert_eq!(filesystem, directory.join("external-fs"));
        assert_eq!(
            helper_paths(&crypto_dirs, None, Some(&directory), &[])
                .unwrap()
                .1,
            directory.join("lurker-fs")
        );
        // Merely placing a filesystem binary next to private crypto does not install a host prerequisite.
        assert!(helper_paths(&crypto_dirs, None, None, &[directory.join("lurker-fs")]).is_err());
        assert!(helper_paths(&[], None, None, &[])
            .unwrap_err()
            .message
            .contains("crypto helper"));
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn only_absent_shutdown_acknowledgement_can_trigger_crash_recovery() {
        let directory = std::env::temp_dir().join(format!(
            "lurker-shutdown-state-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        fs::write(directory.join("ready"), b"ready\n").unwrap();
        assert_eq!(shutdown_state(&directory).unwrap(), ShutdownState::Unacknowledged);
        assert!(needs_recovery(&directory).unwrap());
        for (bytes, expected) in [
            (b"stopped\n".as_slice(), ShutdownState::Clean),
            (b"io-error\n".as_slice(), ShutdownState::IoError),
            (b"failed\n".as_slice(), ShutdownState::Failed),
            (b"stop".as_slice(), ShutdownState::Failed),
            (b"".as_slice(), ShutdownState::Failed),
        ] {
            fs::write(directory.join("stopped"), bytes).unwrap();
            fs::set_permissions(directory.join("stopped"), fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(shutdown_state(&directory).unwrap(), expected);
            assert!(!needs_recovery(&directory).unwrap());
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn shutdown_acknowledgement_rejects_links_unsafe_modes_and_oversized_records() {
        let directory = std::env::temp_dir().join(format!(
            "lurker-shutdown-identity-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let stopped = directory.join("stopped");
        fs::write(&stopped, b"stopped\n").unwrap();
        fs::set_permissions(&stopped, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(shutdown_state(&directory).is_err());
        fs::set_permissions(&stopped, fs::Permissions::from_mode(0o600)).unwrap();
        fs::hard_link(&stopped, directory.join("alias")).unwrap();
        assert!(shutdown_state(&directory).is_err());
        fs::remove_file(directory.join("alias")).unwrap();
        fs::write(&stopped, [b'x'; 33]).unwrap();
        assert!(shutdown_state(&directory).is_err());
        fs::remove_file(&stopped).unwrap();
        std::os::unix::fs::symlink(directory.join("missing"), &stopped).unwrap();
        assert!(shutdown_state(&directory).is_err());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn known_filesystem_failure_preserves_session_and_source_without_cleanup() {
        let directory = std::env::temp_dir().join(format!(
            "lurker-shutdown-failure-{}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let source = directory.join("vault");
        fs::write(&source, b"encrypted fixture bytes").unwrap();
        let session = Session {
            version: 1,
            provider: Provider::Veracrypt4,
            crypto_process: None,
            owner_uid: None,
            source: source.clone(),
            source_device: 0,
            source_inode: 0,
            mountpoint: directory.join("unmounted"),
            created_mountpoint: false,
            raw_mount_id: None,
            filesystem_mount_id: None,
            filesystem: Some("xfs".into()),
            readonly: false,
            process: None,
        };
        save_session(&directory, &session).unwrap();
        let original_record = fs::read(directory.join("session.json")).unwrap();
        let tools = Tools {
            crypto: directory.join("must-not-run-crypto"),
            filesystem: directory.join("must-not-run-filesystem"),
            fusermount: directory.join("must-not-run-fusermount"),
        };
        for acknowledgement in [b"io-error\n".as_slice(), b"failed\n".as_slice()] {
            fs::write(directory.join("stopped"), acknowledgement).unwrap();
            fs::set_permissions(directory.join("stopped"), fs::Permissions::from_mode(0o600)).unwrap();
            let error = close_session(&tools, &directory, &session).unwrap_err();
            assert!(error.message.contains("automatic journal recovery was not attempted"));
            assert!(!needs_recovery(&directory).unwrap());
            assert_eq!(fs::read(&source).unwrap(), b"encrypted fixture bytes");
            assert_eq!(fs::read(directory.join("session.json")).unwrap(), original_record);
            assert_eq!(fs::read(directory.join("stopped")).unwrap(), acknowledgement);
        }
        fs::remove_dir_all(directory).unwrap();
    }
}

pub(crate) fn veracrypt_program() -> AppResult<PathBuf> {
    Ok(Tools::resolve(true)?.crypto)
}

/// Check installed login-user prerequisites without creating state or opening storage.
/// Root never resolves or executes user-configured helper probes.
pub fn unprivileged_veracrypt_readiness() -> AppResult<()> {
    require_login_user(crate::effective_uid())?;
    Tools::resolve(true).map(|_| ())
}

fn require_login_user(uid: u32) -> AppResult<()> {
    if uid == 0 {
        return Err(AppError::new(
            "Unprivileged helper readiness must be checked as your login user, without sudo.",
        ));
    }
    Ok(())
}

pub(crate) fn veracrypt_readiness(needs_filesystem: bool) -> AppResult<()> {
    Tools::for_operation(VolumeType::Veracrypt, true, needs_filesystem).map(|_| ())
}

pub(crate) fn luks_readiness(kind: VolumeType, needs_filesystem: bool) -> AppResult<()> {
    Tools::for_operation(kind, true, needs_filesystem).map(|_| ())
}

fn crypto_path(directories: &[PathBuf]) -> AppResult<PathBuf> {
    directories.iter().map(|p| p.join("lurker-veracrypt"))
        .find(|p| executable(p))
        .ok_or_else(|| AppError::new("Private VeraCrypt crypto helper is missing. Install a Lurker package with unprivileged crypto support."))
}

#[cfg(test)]
fn helper_paths(
    crypto_directories: &[PathBuf],
    filesystem_override: Option<PathBuf>,
    legacy_directory: Option<&Path>,
    host_candidates: &[PathBuf],
) -> AppResult<(PathBuf, PathBuf)> {
    Ok((crypto_path(crypto_directories)?, filesystem_path(filesystem_override, legacy_directory, host_candidates)?))
}

fn filesystem_path(filesystem_override: Option<PathBuf>, legacy_directory: Option<&Path>, host_candidates: &[PathBuf]) -> AppResult<PathBuf> {
    let filesystem = if let Some(path) = filesystem_override {
        path
    } else if let Some(directory) = legacy_directory {
        // Explicit development overrides are accepted only in the login-user route.
        directory.join("lurker-fs")
    } else {
        host_candidates.iter().filter_map(|path| crate::trusted_privileged_executable(path).ok())
            .next().ok_or_else(|| AppError::new("Host filesystem helper is missing. Ask your administrator to install the protocol-5 lurker-fs prerequisite separately from Lurker."))?
    };
    if !executable(&filesystem) {
        return Err(AppError::new(
            "Configured host filesystem helper is not executable.",
        ));
    }
    Ok(filesystem)
}

fn probe_helper(program: &Path, version: &str) -> AppResult<()> {
    let mut child = Command::new(program)
        .arg("--lurker-userspace-version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Failed to inspect userspace helper", e))?;
    let mut stdout = child.stdout.take().unwrap();
    // Only this owned pipe is changed; a probe may neither block readiness nor
    // allocate arbitrary output supplied by a development helper override.
    let fd = stdout.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        let _ = child.kill();
        let _ = child.wait();
        return Err(AppError::new(
            "Cannot bound the userspace helper readiness probe.",
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut bytes = Vec::new();
    let valid = loop {
        let mut buffer = [0u8; 256];
        match stdout.read(&mut buffer) {
            Ok(0) => match child.try_wait() {
                Ok(Some(status)) => {
                    break status.success() && bytes == format!("{version}\n").as_bytes()
                }
                Ok(None) => {}
                Err(_) => break false,
            },
            Ok(count) => {
                bytes.extend_from_slice(&buffer[..count]);
                if bytes.len() > 256 {
                    break false;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break false,
        }
        if Instant::now() >= deadline {
            break false;
        }
        thread::sleep(Duration::from_millis(10));
    };
    if !valid {
        let _ = child.kill();
        let _ = child.wait();
        return Err(AppError::new(format!("Incompatible or unresponsive userspace helper: {}. Expected {version}. Install the matching component.", program.display())));
    }
    Ok(())
}

impl Tools {
    fn resolve(backends_needed: bool) -> AppResult<Self> {
        Self::for_operation(VolumeType::Veracrypt, backends_needed, true)
    }

    fn for_operation(kind: VolumeType, backends_needed: bool, needs_filesystem: bool) -> AppResult<Self> {
        require_login_user(crate::effective_uid())?;
        let fusermount = find_program("fusermount3")?;
        if !backends_needed {
            return Ok(Self {
                crypto: PathBuf::new(),
                filesystem: PathBuf::new(),
                fusermount,
            });
        }
        let legacy = std::env::var_os("LURKER_USERSPACE_DIR").map(PathBuf::from);
        let directories = if let Some(path) = &legacy {
            vec![path.clone()]
        } else {
            let mut paths = Vec::new();
            if let Ok(exe) = std::env::current_exe() {
                if let Some(parent) = exe.parent() {
                    paths.push(parent.join("userspace"));
                    paths.push(parent.join("backends"));
                    paths.push(parent.join("../libexec/lurker/backends"));
                }
            }
            paths.push("/usr/lib/lurker/userspace".into());
            paths
        };
        let is_luks = matches!(kind, VolumeType::Luks | VolumeType::Luks1);
        let crypto = if is_luks {
            directories.iter().map(|p| p.join("lurker-luks")).find(|p| executable(p))
                .ok_or_else(|| AppError::new("Missing private LUKS sector provider."))?
        } else { crypto_path(&directories)? };
        probe_helper(&crypto, if is_luks { LUKS_HELPER_VERSION } else { CRYPTO_HELPER_VERSION })?;
        if !needs_filesystem {
            return Ok(Self { crypto, filesystem: PathBuf::new(), fusermount });
        }
        let host_candidates = [
            "/usr/local/libexec/lurker-fs",
            "/usr/local/bin/lurker-fs",
            "/usr/libexec/lurker-fs",
            "/usr/bin/lurker-fs",
        ]
        .map(PathBuf::from);
        let filesystem = filesystem_path(
            std::env::var_os("LURKER_FILESYSTEM_HELPER").map(PathBuf::from),
            legacy.as_deref(),
            &host_candidates,
        )?;
        let tools = Self {
            crypto,
            filesystem,
            fusermount,
        };
        probe_helper(&tools.filesystem, FILESYSTEM_HELPER_VERSION)?;
        Ok(tools)
    }
}

fn checked(command: &mut Command, input: Option<&str>, temp_dir: Option<&Path>) -> AppResult<()> {
    // wxWidgets uses the process locale for argv and passphrase conversion.
    // C alone corrupts non-ASCII paths before VeraCrypt opens the file.
    command
        .env("LC_ALL", "C.UTF-8")
        .env("LANG", "C.UTF-8")
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(dir) = temp_dir {
        command.env("TMPDIR", dir);
    }
    let mut child = command.spawn().map_err(|e| {
        let program = Path::new(command.get_program());
        AppError::io(format!("Failed to start {}", program.display()), e)
    })?;
    let sent = if let Some(secret) = input {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(secret.as_bytes())
            .and_then(|_| stdin.write_all(b"\n"))
    } else {
        Ok(())
    };
    let result = child
        .wait_with_output()
        .map_err(|e| AppError::io("Failed waiting for userspace tool", e))?;
    if result.status.success() {
        return sent.map_err(|e| AppError::io("Failed to send passphrase", e));
    }
    let mut detail: String = String::from_utf8_lossy(&result.stderr)
        .chars()
        .take(8192)
        .collect();
    if let Some(secret) = input {
        if !secret.is_empty() {
            detail = detail.replace(secret, "[redacted]");
        }
    }
    let program = Path::new(command.get_program());
    Err(AppError::new(format!(
        "{} failed: {}",
        program.file_name().unwrap_or_default().to_string_lossy(),
        detail.trim()
    )))
}

fn passphrase(supplied: Option<String>, create: bool) -> AppResult<Zeroizing<String>> {
    let secret = if let Some(s) = supplied {
        Zeroizing::new(s)
    } else {
        if !std::io::stdin().is_terminal() {
            return Err(AppError::new(
                "Passphrase entry requires a terminal or the desktop app.",
            ));
        }
        let value = Zeroizing::new(prompt_passphrase("Passphrase: ")
            .map_err(|e| AppError::io("Failed to read passphrase", e))?);
        if create {
            let confirmed = Zeroizing::new(prompt_passphrase("Confirm passphrase: ")
                .map_err(|e| AppError::io("Failed to confirm passphrase", e))?);
            if value != confirmed {
                return Err(AppError::new("Passphrase confirmation does not match."));
            }
        }
        value
    };
    if secret.is_empty() || secret.contains(['\0', '\n', '\r']) {
        return Err(AppError::new(
            "Passphrase must be non-empty and contain no NUL or newline characters.",
        ));
    }
    Ok(secret)
}

fn mount_at(path: &Path) -> AppResult<Option<MountInfo>> {
    let mut matches = read_mountinfo()?.into_iter().filter(|m| m.mount_point == path);
    let mount = matches.next();
    if matches.next().is_some() {
        return Err(AppError::new("Stacked mounts prevent safe volume identification."));
    }
    Ok(mount)
}

fn open_raw(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    secret: &str,
    keyfile: Option<&Path>,
) -> AppResult<()> {
    if session.provider != Provider::Veracrypt4 {
        return luks::open(tools, dir, session, secret, keyfile);
    }
    let mut args: Vec<OsString> = [
        "-t",
        "--mount",
        "--filesystem=none",
        "--stdin",
        "--non-interactive",
        "--pim=0",
        "-k",
        "",
        "--protect-hidden=no",
    ]
    .map(OsString::from)
    .into();
    let key_index = args.iter().position(|arg| arg == "-k").unwrap() + 1;
    args[key_index] = crate::credentials::veracrypt_keyfiles(keyfile)?;
    args.push(
        if session.readonly {
            "--mount-options=nokernelcrypto,ro"
        } else {
            "--mount-options=nokernelcrypto"
        }
        .into(),
    );
    args.push(session.source.as_os_str().into());
    let result = checked(
        Command::new(&tools.crypto).args(&args),
        Some(secret),
        Some(&dir.join("raw")),
    );
    // Persist a partial attachment too, so failure recovery only closes our mount.
    session.raw_mount_id = mount_at(session.provider.raw(dir).parent().unwrap())?.map(|m| m.mount_id);
    save_session(dir, session)?;
    result?;
    if session.raw_mount_id.is_none() || !session.provider.raw(dir).is_file() {
        return Err(AppError::new(
            "VeraCrypt did not expose the decrypted file image.",
        ));
    }
    Ok(())
}

fn filesystem_type(raw: &Path) -> AppResult<String> {
    let mut file =
        File::open(raw).map_err(|e| AppError::io("Failed to inspect decrypted filesystem", e))?;
    let mut at = |offset, len| -> AppResult<Vec<u8>> {
        let mut bytes = vec![0; len];
        file.seek(SeekFrom::Start(offset))
            .and_then(|_| file.read_exact(&mut bytes))
            .map_err(|e| AppError::io("Failed to read filesystem signature", e))?;
        Ok(bytes)
    };
    let mut matches = [
        ("btrfs", at(65536 + 64, 8)? == b"_BHRfS_M"),
        ("ext4", at(1024 + 56, 2)? == [0x53, 0xef]),
        ("exfat", at(3, 8)? == b"EXFAT   "),
        ("ntfs3", at(3, 8)? == b"NTFS    "),
        ("xfs", at(0, 4)? == b"XFSB"),
        ("vfat", at(54, 3)? == b"FAT" || at(82, 3)? == b"FAT"),
    ].into_iter().filter_map(|(name, found)| found.then_some(name));
    match (matches.next(), matches.next()) {
        (Some(name), None) => Ok(name.into()),
        (Some(_), Some(_)) => Err(AppError::new("Conflicting filesystem signatures. Refusing to mount.")),
        _ => Err(AppError::new("Unsupported userspace filesystem. Supported: Btrfs, ext2/3/4, exFAT, FAT and NTFS/XFS when enabled in the helper.")),
    }
}

fn check_filesystem(actual: &str, requested: Option<crate::CreateFilesystem>, recorded: Option<&str>) -> AppResult<()> {
    use crate::CreateFilesystem::*;
    let expected = match requested {
        Some(Btrfs) => Some("btrfs"),
        Some(Ext4) => Some("ext4"),
        Some(Exfat) => Some("exfat"),
        Some(Ntfs) => Some("ntfs3"),
        Some(Xfs) => Some("xfs"),
        Some(Fat32) => Some("vfat"),
        None => recorded,
        _ => return Err(AppError::new("Unsupported login-user filesystem.")),
    };
    if expected.is_some_and(|name| name != actual) {
        return Err(AppError::new("Decrypted filesystem differs from the requested or recorded type."));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn decrypted_view_must_have_one_matching_signature_before_mount_or_recovery() {
    use crate::CreateFilesystem::*;
    use std::os::unix::fs::FileExt;
    let path = std::env::temp_dir().join(format!("lurker-fs-signature-{}", std::process::id()));
    let file = File::create_new(&path).unwrap();
    file.set_len(128 * 1024).unwrap();
    assert!(filesystem_type(&path).is_err());
    file.write_all_at(b"_BHRfS_M", 65536 + 64).unwrap();
    assert_eq!(filesystem_type(&path).unwrap(), "btrfs");
    assert!(check_filesystem("btrfs", Some(Btrfs), None).is_ok());
    assert!(check_filesystem("btrfs", Some(Ext4), None).is_err());
    assert!(check_filesystem("btrfs", None, Some("xfs")).is_err());
    assert!(check_filesystem("btrfs", None, Some("btrfs")).is_ok());
    assert!(check_filesystem("ext4", None, None).is_ok());
    file.write_all_at(&[0x53, 0xef], 1024 + 56).unwrap();
    assert!(filesystem_type(&path).unwrap_err().message.contains("Conflicting"));
    fs::remove_file(path).unwrap();
}

fn verify_user_filesystem(provider: Provider, detected: &str) -> AppResult<()> {
    if provider != Provider::Veracrypt4
        && !(detected == "btrfs"
            && crate::vault_modes::linux_user_luks_filesystem(provider.method(), crate::CreateFilesystem::Btrfs))
    {
        return Err(AppError::new("This filesystem is unavailable for login-user LUKS vaults."));
    }
    Ok(())
}

#[test]
fn detection_cannot_borrow_a_writer_from_another_provider() {
    for provider in [Provider::Luks1V1, Provider::Luks2V1] {
        assert!(verify_user_filesystem(provider, "btrfs").is_ok());
        for other in ["ext4", "exfat", "ntfs3", "vfat", "xfs"] {
            assert!(verify_user_filesystem(provider, other).is_err());
            assert!(verify_user_filesystem(Provider::Veracrypt4, other).is_ok());
        }
    }
}

fn start_filesystem(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    initialize: Option<crate::CreateFilesystem>,
) -> AppResult<Child> {
    let filesystem = filesystem_type(&session.provider.raw(dir))?;
    verify_user_filesystem(session.provider, &filesystem)?;
    check_filesystem(&filesystem, initialize, session.filesystem.as_deref())?;
    let ready = dir.join("ready");
    let log = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("filesystem.log"))
        .map_err(|e| AppError::io("Failed to open filesystem log", e))?;
    let mut command = Command::new(&tools.filesystem);
    command.args(["-f", "-s", "-o", &format!("type={filesystem},mb=192")]);
    if filesystem == "btrfs" {
        command.args(["-o", "opts=compress=zstd"]);
    }
    if matches!(filesystem.as_str(), "vfat" | "exfat" | "ntfs3") {
        // These filesystems synthesize ownership at mount time. Escape the
        // comma so libfuse passes the whole option string to the LKL driver.
        command.args([
            "-o",
            &format!(
                "opts=uid={}\\,gid={}\\,umask=0077",
                crate::effective_uid(),
                unsafe { libc::getegid() }
            ),
        ]);
    }
    if session.readonly {
        command.args(["-o", "ro"]);
    }
    command
        .arg(session.provider.raw(dir))
        .arg(&session.mountpoint)
        .env("LURKER_READY_FILE", &ready)
        .env("LURKER_STOPPED_FILE", dir.join("stopped"))
        .env_remove("LURKER_INIT_OWNER")
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            log.try_clone()
                .map_err(|e| AppError::io("Failed to open log", e))?,
        ))
        .stderr(Stdio::from(log));
    if initialize.is_some() {
        command.env("LURKER_INIT_OWNER", "1");
    }
    // A mounted filesystem outlives its CLI/helper. Give the foreground FUSE
    // driver its own session so closing the caller's terminal cannot hang it up.
    // SAFETY: setsid is the only pre-exec syscall; no locks or Rust state are used.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = command
        .spawn()
        .map_err(|e| AppError::io("Failed to start userspace filesystem", e))?;
    session.process = process_identity(child.id());
    session.filesystem = Some(filesystem);
    save_session(dir, session)?;
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        session.filesystem_mount_id = mount_at(&session.mountpoint)?.map(|m| m.mount_id);
        if ready.exists() && session.filesystem_mount_id.is_some() {
            save_session(dir, session)?;
            return Ok(child);
        }
        if child
            .try_wait()
            .map_err(|e| AppError::io("Failed to inspect filesystem process", e))?
            .is_some()
            || Instant::now() >= deadline
        {
            save_session(dir, session)?;
            let detail = fs::read_to_string(dir.join("filesystem.log")).unwrap_or_default();
            let reason = detail
                .lines()
                .find(|line| line.starts_with("can't mount disk:"))
                .or_else(|| detail.lines().rev().find(|line| !line.starts_with('[')))
                .unwrap_or("driver did not acknowledge startup");
            let recovery = if detail.contains("recovery required") {
                " The filesystem needs recovery; open it read/write first."
            } else {
                ""
            };
            return Err(AppError::new(format!(
                "Userspace filesystem did not start: {reason}.{recovery}"
            )));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn process_identity(pid: u32) -> Option<ProcessIdentity> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let (_, fields) = stat.rsplit_once(") ")?;
    let values: Vec<_> = fields.split_whitespace().collect();
    if values.first().is_some_and(|v| *v == "Z") {
        return None;
    }
    Some(ProcessIdentity {
        pid,
        start_time: values.get(19)?.parse().ok()?,
    })
}

fn process_alive(identity: &ProcessIdentity) -> bool {
    process_identity(identity.pid).is_some_and(|p| p.start_time == identity.start_time)
}

#[derive(Debug, PartialEq, Eq)]
enum ShutdownState {
    Unacknowledged,
    Clean,
    IoError,
    Failed,
}

fn shutdown_state(dir: &Path) -> AppResult<ShutdownState> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("stopped"))
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ShutdownState::Unacknowledged);
        }
        Err(error) => {
            return Err(AppError::io("Cannot inspect filesystem shutdown acknowledgement; encrypted image retained", error));
        }
    };
    let metadata = file.metadata().map_err(|error| {
        AppError::io("Cannot identify filesystem shutdown acknowledgement", error)
    })?;
    if !metadata.is_file()
        || metadata.uid() != crate::effective_uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o077 != 0
        || metadata.len() > 32
    {
        return Err(AppError::new("Invalid filesystem shutdown acknowledgement; the encrypted image remains open."));
    }
    let mut bytes = Vec::new();
    file.take(33)
        .read_to_end(&mut bytes)
        .map_err(|error| AppError::io("Cannot read filesystem shutdown acknowledgement", error))?;
    Ok(match bytes.as_slice() {
        b"stopped\n" => ShutdownState::Clean,
        b"io-error\n" => ShutdownState::IoError,
        // A present partial, unknown or explicit failed record is not proof of
        // a crash. Never erase it and hide a known failure by replaying a journal.
        _ => ShutdownState::Failed,
    })
}

fn needs_recovery(dir: &Path) -> AppResult<bool> {
    Ok(shutdown_state(dir)? == ShutdownState::Unacknowledged
        && (dir.join("ready").exists() || dir.join("recovering").exists()))
}

fn close_session(tools: &Tools, dir: &Path, session: &Session) -> AppResult<()> {
    if let Some(mount) = mount_at(&session.mountpoint)? {
        if session.filesystem_mount_id != Some(mount.mount_id) {
            return Err(AppError::new(
                "Mountpoint now belongs to a different mount. Refusing to unmount it.",
            ));
        }
        checked(
            Command::new(&tools.fusermount)
                .arg("-u")
                .arg(&session.mountpoint),
            None,
            None,
        )?;
    }
    if let Some(process) = &session.process {
        let deadline = Instant::now() + DRAIN_TIMEOUT;
        while process_alive(process) {
            if Instant::now() >= deadline {
                return Err(AppError::new("Filesystem is still flushing. The encrypted image remains open; retry unmount after it finishes."));
            }
            thread::sleep(Duration::from_millis(25));
        }
        // Reap the driver when this process also performed the mount. A
        // desktop helper's detached driver is instead reaped by its adopter.
        unsafe {
            libc::waitpid(process.pid as i32, std::ptr::null_mut(), libc::WNOHANG);
        }
    }
    match shutdown_state(dir)? {
        ShutdownState::IoError => {
            return Err(AppError::new("The filesystem reported a backing I/O or flush failure. Its encrypted image and session remain open; automatic journal recovery was not attempted. Inspect filesystem.log before recovery."));
        }
        ShutdownState::Failed => {
            return Err(AppError::new("The filesystem reported a shutdown failure or an invalid acknowledgement. Its encrypted image and session remain open; automatic journal recovery was not attempted. Inspect filesystem.log before recovery."));
        }
        _ => {}
    }
    if needs_recovery(dir)? {
        return Err(AppError::new("The filesystem did not confirm a clean shutdown. Its encrypted image remains open for recovery; inspect the session filesystem.log before retrying."));
    }
    let raw = session.provider.raw(dir);
    if let Some(mount) = mount_at(raw.parent().unwrap())? {
        if session.raw_mount_id != Some(mount.mount_id)
            || (session.provider != Provider::Veracrypt4
                && !luks::owns_mount(dir, &mount, session.readonly)?) {
            return Err(AppError::new(
                "Encrypted image mount changed. Refusing to close an unrelated mount.",
            ));
        }
        checked(
            Command::new(&tools.fusermount)
                .arg("-u")
                .arg(raw.parent().unwrap()),
            None,
            None,
        )?;
    }
    if let Some(identity) = &session.crypto_process {
        luks::confirm_stop(dir, identity)?;
    }
    if session.created_mountpoint {
        let _ = fs::remove_dir(&session.mountpoint);
    }
    if read_mountinfo()?
        .iter()
        .any(|m| m.mount_point.starts_with(dir))
    {
        return Err(AppError::new(
            "Session contains an unexpected mount. Retaining its files for recovery.",
        ));
    }
    fs::remove_dir_all(dir).map_err(|e| AppError::io("Failed to remove closed session", e))
}

fn validate_source(source: &Path, kind: VolumeType) -> AppResult<PathBuf> {
    let source = fs::canonicalize(expand(source)?)
        .map_err(|e| AppError::io("Failed to resolve container file", e))?;
    if !source.is_file() {
        return Err(AppError::new(
            "Unprivileged mode supports regular file containers only.",
        ));
    }
    let mut file = OpenOptions::new().read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&source)
        .map_err(|e| AppError::io("Failed to open container", e))?;
    crate::linux_source::verify_path_identity(&file, &source)?;
    let mut header = [0; 8];
    file.read_exact(&mut header).map_err(|e| AppError::io("Failed to read container", e))?;
    let matches = match &header {
        b"LUKS\xba\xbe\0\x01" => kind == VolumeType::Luks1,
        b"LUKS\xba\xbe\0\x02" => kind == VolumeType::Luks,
        _ => !header.starts_with(b"LUKS\xba\xbe") && kind == VolumeType::Veracrypt,
    };
    if !matches {
        return Err(AppError::new("Vault header does not match the selected login-user provider."));
    }
    Ok(source)
}

#[test]
fn user_source_header_is_bound_to_the_selected_provider() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault");
    use VolumeType::{Luks, Luks1, Veracrypt};
    for (header, expected) in [
        (b"LUKS\xba\xbe\0\x01", Some(Luks1)),
        (b"LUKS\xba\xbe\0\x02", Some(Luks)),
        (b"LUKS\xba\xbe\0\x03", None),
        (b"unmarked", Some(Veracrypt)),
    ] {
        fs::write(&path, header).unwrap();
        for method in [Luks1, Luks, Veracrypt] {
            assert_eq!(validate_source(&path, method).is_ok(), Some(method) == expected);
        }
    }
}

fn expand(path: &Path) -> AppResult<PathBuf> {
    if path == Path::new("~") || path.starts_with("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| AppError::new("HOME is not set."))?;
        return Ok(PathBuf::from(home).join(path.strip_prefix("~").unwrap()));
    }
    Ok(path.into())
}

fn assert_unused(runtime: &Runtime, source: &Path) -> AppResult<()> {
    let identity = fs::metadata(source).ok().map(|m| (m.dev(), m.ino()));
    for (_, session) in runtime.sessions()? {
        if session.source == source
            || identity == Some((session.source_device, session.source_inode))
        {
            return Err(AppError::new(
                "Container has an active userspace session. Unmount it first.",
            ));
        }
    }
    if identity.is_some() {
        let entries = fs::read_dir("/sys/class/block")
            .map_err(|e| AppError::io("Failed to inspect active file devices", e))?;
        for entry in entries {
            let entry =
                entry.map_err(|e| AppError::io("Failed to inspect active file devices", e))?;
            if !entry.file_name().to_string_lossy().starts_with("loop") {
                continue;
            }
            let backing = match fs::read_to_string(entry.path().join("loop/backing_file")) {
                Ok(value) => value,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => {
                    return Err(AppError::io(
                        "Failed to inspect active loop backing file",
                        e,
                    ))
                }
            };
            let path = backing.trim_end_matches('\n');
            if path.ends_with(" (deleted)") {
                return Err(AppError::new("An active loop backing file was deleted or is ambiguous. Cannot prove the container is unused."));
            }
            let metadata = fs::metadata(path).map_err(|error| AppError::io("Cannot identify an active loop backing file. Refusing an ambiguous userspace open", error))?;
            if Some((metadata.dev(), metadata.ino())) == identity {
                return Err(AppError::new(
                    "Container is already attached to a kernel loop device. Unmount it first.",
                ));
            }
        }
    }
    Ok(())
}

fn mount(runtime: &Runtime, tools: &Tools, mut c: MountCommand, output: Output) -> AppResult<()> {
    let source = validate_source(&c.source, c.volume_type)?;
    assert_unused(runtime, &source)?;
    let secret = if c.keyfile.is_some() {
        Zeroizing::new(String::new())
    } else {
        passphrase(c.passphrase.take(), false)?
    };
    if c.open_only {
        // No filesystem worker or recovery journal is needed for a raw view.
        let (dir, mut session) = runtime.reserve(&source, Some((&runtime.path.join("unmounted"), false)), c.readonly, Provider::for_method(c.volume_type)?)?;
        if let Err(error) = open_raw(tools, &dir, &mut session, &secret, c.keyfile.as_deref()) {
            close_session(tools, &dir, &session)?;
            return Err(error);
        }
        output.success(&format!("Unlocked {} at {}", source.display(), session.provider.raw(&dir).display()));
        return Ok(());
    }
    let mountpoint = absolute_path(&expand(&c.mountpoint)?)?;
    if mount_at(&mountpoint)?.is_some() {
        return Err(AppError::new("Mountpoint is already mounted."));
    }
    let created = !mountpoint.exists();
    if created {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&mountpoint)
            .map_err(|e| AppError::io("Failed to create mountpoint", e))?;
    }
    if !mountpoint.is_dir()
        || fs::read_dir(&mountpoint)
            .map_err(|e| AppError::io("Failed to inspect mountpoint", e))?
            .next()
            .is_some()
    {
        return Err(AppError::new("Mountpoint must be an empty directory."));
    }
    let (dir, mut session) = runtime.reserve(&source, Some((&mountpoint, created)), c.readonly, Provider::for_method(c.volume_type)?)?;
    let result = (|| {
        open_raw(tools, &dir, &mut session, &secret, c.keyfile.as_deref())?;
        drop(secret);
        start_filesystem(tools, &dir, &mut session, None)?;
        Ok(())
    })();
    if let Err(error) = result {
        if let Err(cleanup) = close_session(tools, &dir, &session) {
            output.warn(&format!(
                "Session retained for recovery: {}",
                cleanup.message
            ));
        }
        return Err(error);
    }
    output.msg2(&format!(
        "Mounted {} at {} without elevation",
        source.display(),
        mountpoint.display()
    ));
    Ok(())
}

fn unmount(
    runtime: &Runtime,
    tools: &Tools,
    c: UnmountCommand,
    output: Output,
    source_only: bool,
) -> AppResult<()> {
    let expanded = expand(&c.target)?;
    let target = absolute_path(&expanded).unwrap_or(expanded);
    let identity = fs::metadata(&target).ok().map(|m| (m.dev(), m.ino()));
    let matches: Vec<_> = runtime
        .sessions()?
        .into_iter()
        .filter(|(dir, s)| {
            s.source == target
                || identity == Some((s.source_device, s.source_inode))
                || (!source_only && (s.mountpoint == target || s.provider.raw(dir) == target))
        })
        .collect();
    if matches.len() != 1 {
        return Err(AppError::new(
            "Target must identify exactly one of your active unprivileged containers.",
        ));
    }
    let (dir, session) = &matches[0];
    if c.volume_type != VolumeType::Auto && c.volume_type != session.provider.method() {
        return Err(AppError::new("Method does not match the recorded login-user provider."));
    }
    if session.source == target && identity.is_some_and(|id| id != (session.source_device, session.source_inode)) {
        return Err(AppError::new("Refusing close by replaced container path."));
    }
    if let Err(error) = close_session(tools, dir, session) {
        // A dead driver cannot flush its lost buffers. Recover its on-disk
        // journal through a new normal-user driver, then require a clean close.
        // Keep both the raw mount and recovery marker on any failure.
        let raw_mount = mount_at(session.provider.raw(dir).parent().unwrap())?;
        if !needs_recovery(dir)?
            || mount_at(&session.mountpoint)?.is_some()
            || session.process.as_ref().is_some_and(process_alive)
            || raw_mount.as_ref().map(|m| m.mount_id) != session.raw_mount_id
            || raw_mount.is_none()
        {
            return Err(error);
        }
        output.warn("The filesystem stopped unexpectedly. Recovering its journal before closing the encrypted image.");
        let backends = Tools::for_operation(session.provider.method(),true,true)?;
        OpenOptions::new()
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("recovering"))
            .map_err(|e| AppError::io("Failed to record filesystem recovery", e))?;
        for marker in ["ready", "stopped"] {
            match fs::remove_file(dir.join(marker)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(AppError::io(
                        "Failed to reset filesystem acknowledgement",
                        e,
                    ))
                }
            }
        }
        let mut recovered = session.clone();
        recovered.process = None;
        recovered.filesystem_mount_id = None;
        save_session(dir, &recovered)?;
        start_filesystem(&backends, dir, &mut recovered, None)?;
        close_session(&backends, dir, &recovered)?;
    }
    output.msg2(&format!(
        "Unmounted {} without elevation",
        session.source.display()
    ));
    Ok(())
}

fn assert_create_target(target: &Path, force: bool) -> AppResult<()> {
    match fs::symlink_metadata(target) {
        Ok(m) if !m.is_file() => Err(AppError::new(
            "Create target must be a regular file; symlinks and devices are refused.",
        )),
        Ok(_) if !force => Err(AppError::new(
            "Target file already exists. Re-run with --force to overwrite it.",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AppError::io("Failed to inspect create target", e)),
    }
}

/// Operate on the verified mount throughout initialization. Never chmod the
/// surrounding staging directory or an unrelated overmount. The filesystem
/// driver sets ownership before it exposes the fresh root.
fn protect_new_root(path: &Path, mount_id: Option<u64>) -> AppResult<()> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| AppError::io("Open new filesystem root", e))?;
    let owner = crate::new_filesystem::invoking_owner()?;
    let inspect = || {
        if Some(crate::workflow::descriptor_mount_id(&root)?) != mount_id
            || mount_at(path)?.map(|mount| mount.mount_id) != mount_id
        {
            return Err(AppError::new("New filesystem mount changed before publication."));
        }
        let meta = root.metadata()
            .map_err(|e| AppError::io("Inspect new filesystem root", e))?;
        if meta.uid() != owner.uid || meta.gid() != owner.gid {
            return Err(AppError::new("New filesystem root has unexpected ownership."));
        }
        Ok(meta.mode() & 0o7777)
    };
    if inspect()? != 0o700 {
        root.set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| AppError::io("Failed to protect new filesystem root", e))?;
    }
    root.sync_all()
        .map_err(|e| AppError::io("Failed to sync new filesystem root", e))?;
    if inspect()? != 0o700 {
        return Err(AppError::new("New filesystem root is not private."));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn new_root_refuses_to_chmod_unmounted_or_substituted_directories() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    let alias = dir.path().join("alias");
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
    std::os::unix::fs::symlink(&root, &alias).unwrap();
    let id = crate::workflow::descriptor_mount_id(&File::open(&root).unwrap()).unwrap();
    assert!(protect_new_root(&root, None).is_err());
    assert!(protect_new_root(&root, Some(id)).is_err());
    assert!(protect_new_root(&alias, Some(id)).is_err());
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o7777, 0o755);
}

fn create(runtime: &Runtime, tools: &Tools, mut c: CreateCommand, output: Output) -> AppResult<()> {
    let secret = if c.keyfile.is_some() {
        Zeroizing::new(String::new())
    } else {
        passphrase(c.passphrase.take(), true)?
    };
    let size = crate::size::size_gb_to_mib(
        c.size_gb
            .as_deref()
            .ok_or_else(|| AppError::new("File container size is required."))?,
    )?;
    let filesystem = c.filesystem.unwrap_or(crate::api::CreateFilesystem::Btrfs);
    if matches!(
        filesystem,
        crate::api::CreateFilesystem::Zfs
            | crate::api::CreateFilesystem::Apfs
            | crate::api::CreateFilesystem::Hammer2
            | crate::api::CreateFilesystem::Ufs2
    ) {
        return Err(AppError::new("Login-user VeraCrypt cannot use APFS, HAMMER2, UFS2 or OpenZFS; the existing LKL helper has none of these drivers."));
    }
    let formatter_name = crate::system::linux_formatter(Some(filesystem))?;
    let minimum = if filesystem == crate::api::CreateFilesystem::Xfs {
        384
    } else {
        128
    };
    if size < minimum {
        return Err(AppError::new(format!(
            "{} file containers must be at least {minimum} MiB.",
            filesystem.as_str()
        )));
    }
    let formatter = std::path::absolute(find_program(formatter_name)?)
        .map_err(|e| AppError::io("Failed to resolve filesystem formatter", e))?;
    let expanded = expand(&c.target)?;
    let parent = expanded
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = fs::canonicalize(parent)
        .map_err(|e| AppError::io("Failed to resolve container directory", e))?;
    let target = parent.join(
        expanded
            .file_name()
            .ok_or_else(|| AppError::new("Target needs a file name."))?,
    );
    if let Some(keyfile) = c.keyfile.as_deref() {
        crate::credentials::ensure_distinct_target(&target, keyfile)?;
    }
    assert_create_target(&target, c.force)?;
    let existing_source_guard = if target.exists() {
        Some(crate::linux_source::lock_file_source(&target)?)
    } else {
        None
    };
    assert_unused(runtime, &target)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let staging = parent.join(format!(".volume.lurker-tmp-{}-{nonce}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging)
        .map_err(|e| AppError::io("Failed to stage new container", e))?;
    let veracrypt = c.volume_type == VolumeType::Veracrypt;
    let temporary = staging.join(if veracrypt { "container.hc" } else { "container.luks" });
    let mut live_session = None;
    let mut clean = true;
    let result = (|| {
        let mut credential = None;
        let formatted = if veracrypt {
            output.msg2("Creating VeraCrypt container without elevation");
            let mut args =
                crate::workflow::userspace_veracrypt_create_args(c.cipher, size, c.keyfile.as_deref())?;
            args.push(temporary.as_os_str().into());
            checked(
                Command::new(&tools.crypto).args(&args),
                Some(&secret),
                Some(&staging),
            )?;
            None
        } else {
            output.msg2("Initializing a private LUKS file without elevation");
            let bytes = luks::credential(&secret, c.keyfile.as_deref())?;
            let file = luks::format(&temporary, size, &c, &bytes)?;
            credential = Some(bytes);
            Some(file)
        };
        let pinned = staging::Staged::from_creator(&temporary, formatted, size)?;
        let (dir, mut session) = runtime.reserve(
            &temporary, None, false, Provider::for_method(c.volume_type)?,
        )?;
        let init_mount = session.mountpoint.clone();
        let identity = (session.source_device, session.source_inode);
        let prepared = (|| {
            pinned.verify(&temporary, Some(identity))?;
            if let Some(bytes) = credential.take() {
                luks::serve(tools, &dir, &mut session, &bytes)?;
            } else {
                open_raw(tools, &dir, &mut session, &secret, c.keyfile.as_deref())?;
            }
            drop(secret);
            // Keep the formatter's mount-table lookups inside our private session.
            let args = crate::system::linux_format_args(
                filesystem,
                crate::new_filesystem::invoking_owner()?,
            );
            checked(
                Command::new(&formatter)
                    .args(&args)
                    .arg(session.provider.raw(&dir))
                    .current_dir(&dir),
                None,
                None,
            )?;
            start_filesystem(tools, &dir, &mut session, Some(filesystem))?;
            // Formatters commonly initialize the root as 0755. Protect only
            // this newly formatted root; reopening existing volumes preserves
            // their stored ownership and permissions.
            protect_new_root(&init_mount, session.filesystem_mount_id)
        })();
        live_session = Some((dir.clone(), session.clone()));
        prepared?;
        close_session(tools, &dir, &session)?;
        live_session = None;
        // The detached VeraCrypt worker may still be closing its backing file
        // after fusermount returns. LUKS has already acknowledged shutdown.
        let wait = if veracrypt { DRAIN_TIMEOUT } else { Duration::ZERO };
        if let Err(error) = pinned.prepare_publication(&temporary, identity, wait) {
            clean = false;
            output.warn(&format!("Container staging retained for recovery at {}", staging.display()));
            return Err(error);
        }
        // Both names can change during the wait. Hold the staged lock through
        // these final checks, atomic publication and the parent directory sync.
        assert_unused(runtime, &target)?;
        assert_create_target(&target, c.force)?;
        pinned.verify(&temporary, Some(identity))?;
        crate::linux_source::publish_locked_container(
            &temporary,
            &target,
            c.force,
            existing_source_guard.as_ref(),
        )?;
        File::open(&parent).and_then(|d| d.sync_all())
            .map_err(|e| AppError::io("Published container but could not confirm directory sync", e))?;
        Ok(())
    })();
    if let Some((dir, session)) = live_session {
        if let Err(error) = close_session(tools, &dir, &session) {
            clean = false;
            output.warn(&format!(
                "Container staging retained for recovery at {}: {}",
                staging.display(),
                error.message
            ));
        }
    }
    if clean {
        let _ = fs::remove_dir_all(&staging);
    }
    result?;
    output.msg2(&format!(
        "Created {} ({}, {}, {}) without elevation",
        target.display(), crate::actions::method_name(c.volume_type),
        filesystem.as_str(),
        c.cipher
    ));
    Ok(())
}

/// Resolve a live or recoverable login-user session by exact target or inode.
/// Never infer authority from a display name, a UUID, or current helper readiness.
pub(crate) fn owner(source: &Path) -> AppResult<Option<VolumeType>> {
    let path = runtime_path()?;
    if !path.exists() { return Ok(None); }
    secure_directory(&path)?;
    let target = absolute_path(source).unwrap_or_else(|_| source.to_owned());
    let id = fs::metadata(&target).ok().map(|m| (m.dev(), m.ino()));
    let mut owner = None;
    for (dir, s) in sessions_in(&path)? {
        let identity = (s.source_device, s.source_inode);
        if s.source == target && id.is_some_and(|current| current != identity) {
            return Err(AppError::new("Container was replaced. Refusing ambiguous close."));
        }
        if s.source == target || id == Some(identity) || s.mountpoint == target || s.provider.raw(&dir) == target {
            if owner.replace(s.provider.method()).is_some() {
                return Err(AppError::new("Target matches multiple login-user vaults."));
            }
        }
    }
    Ok(owner)
}

pub fn list_active_volumes() -> AppResult<Vec<ActiveVolume>> {
    if crate::effective_uid() == 0 {
        return Ok(Vec::new());
    }
    let path = runtime_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    secure_directory(&path)?;
    let mounts = read_mountinfo()?;
    let mut result = Vec::new();
    for (dir, session) in sessions_in(&path)? {
        let raw_open = mounts.iter().any(|m| {
            Some(m.mount_id) == session.raw_mount_id
                && m.mount_point == session.provider.raw(&dir).parent().unwrap()
        });
        let mounted = mounts.iter().find(|m| {
            Some(m.mount_id) == session.filesystem_mount_id && m.mount_point == session.mountpoint
        });
        if !raw_open && mounted.is_none() && !session.process.as_ref().is_some_and(process_alive) {
            continue;
        }
        result.push(ActiveVolume {
            backend: Some(match session.provider {
                Provider::Veracrypt4 => "lurker-veracrypt",
                Provider::Luks1V1 | Provider::Luks2V1 => "lurker-luks",
            }.into()),
            privilege_mode: PrivilegeMode::Unprivileged,
            mapper_name: session
                .source
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .into_owned(),
            mapper_path: session.provider.raw(&dir),
            source_path: Some(session.source),
            readonly: session.readonly,
            mountpoint: mounted.map(|_| session.mountpoint),
            filesystem_type: session.filesystem,
        });
    }
    Ok(result)
}

pub fn check_privileged_conflicts(command: &CommandAction) -> AppResult<()> {
    if crate::effective_uid() == 0 {
        return Ok(());
    }
    let source = match command {
        CommandAction::Create(c) => &c.target,
        CommandAction::Mount(c) => &c.source,
        CommandAction::Unmount(_) => return Ok(()),
        CommandAction::Keyslots(c) => &c.source,
    };
    let source = absolute_path(&expand(source)?)?;
    let identity = fs::metadata(&source).ok().map(|m| (m.dev(), m.ino()));
    for (_, s) in sessions_in(&runtime_path()?)? {
        if s.source == source || identity == Some((s.source_device, s.source_inode)) {
            return Err(AppError::new("Container has an active unprivileged session. Unmount it before using the privileged route."));
        }
    }
    Ok(())
}
