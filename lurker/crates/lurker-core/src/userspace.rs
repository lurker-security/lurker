//! Linux file containers served by separate crypto and filesystem processes.
//! No command in this module invokes sudo, pkexec, mount, loop, or device-mapper.
mod luks;
use crate::linux_source::staging;
use crate::credentials::prompt_passphrase;
use crate::linux::{absolute_path, read_mountinfo, MountInfo};
use crate::{
    ActiveVolume, AppError, AppResult, CommandAction, CreateCommand, MountCommand, Output,
    PrivilegeMode, SourceKind, UnmountCommand, VolumeType,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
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
    validate_command(&command)?;
    let runtime = Runtime::lock()?;
    let tools = match &command {
        CommandAction::Unmount(_) => Tools::for_operation(None, false)?,
        CommandAction::Mount(c) => Tools::for_operation(Some(c.volume_type), !c.open_only)?,
        _ => Tools::for_operation(Some(command.volume_type()), true)?,
    };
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
    require_login_user()?;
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
    Ok(crate::paths::runtime()?.join("userspace"))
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
        request: Option<&MountCommand>,
    ) -> AppResult<(PathBuf, Session)> {
        let metadata =
            fs::metadata(source).map_err(|e| AppError::io("Failed to inspect container", e))?;
        if let Some(command) = request {
            command.check_file_identity(&metadata)?;
        }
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
    use rustix::io::Errno;
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0 && m.mode() & 0o6000 == 0)
        && matches!(
            rustix::fs::getxattr_query(path, "security.capability"),
            Err(Errno::NODATA | Errno::OPNOTSUPP)
        )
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
        let root = crate::temporary_fixture().unwrap();
        let source = root.path().join("staging");
        let runtime = Runtime {
            path: root.path().join("runtime"),
            _lock: File::create(&source).unwrap(),
        };
        secure_directory(&runtime.path).unwrap();
        for provider in [Provider::Veracrypt4, Provider::Luks1V1, Provider::Luks2V1] {
            let (dir, session) = runtime.reserve(&source, None, false, provider, None).unwrap();
            assert_eq!(dir.parent(), Some(runtime.path.as_path()));
            assert_eq!(session.mountpoint, dir.join("filesystem"));
            assert!(session.created_mountpoint);
            assert_eq!(session.source, source);
            assert_eq!(fs::symlink_metadata(&session.mountpoint).unwrap().mode(), 0o40700);
            assert!(dir.join("raw").is_dir());
        }
        let target = root.path().join("explicit");
        let (_, session) = runtime.reserve(&source, Some((&target, false)), true, Provider::Luks1V1, None).unwrap();
        assert_eq!(session.mountpoint, target);
        assert!(!session.created_mountpoint && session.readonly && !target.exists());
    }

    #[test]
    fn listing_reclaims_only_idle_sessions_under_lock() {
        let root = crate::temporary_fixture().unwrap();
        let source = root.path().join("source");
        let runtime = Runtime { path: root.path().into(), _lock: File::create(&source).unwrap() };
        let (dir, mut s) = runtime.reserve(&source, None, false, Provider::Veracrypt4, None).unwrap();
        let list = || inventory(root.path(), Some(&runtime), &[], &[]).unwrap();
        assert!(inventory(root.path(), None, &[], &[]).unwrap().is_empty());
        assert!(dir.exists());
        s.process = process_identity(std::process::id());
        save_session(&dir, &s).unwrap();
        assert!(list().is_empty() && dir.exists());
        s.process = None;
        s.raw_mount_id = Some(42);
        save_session(&dir, &s).unwrap();
        let mount = MountInfo {
            mount_id: 42, private_fuse_uid: Some(crate::effective_uid()), readonly: false,
            mount_point: s.provider.raw(&dir).parent().unwrap().into(),
            source: Some("veracrypt".into()), fs_type: "fuse.veracrypt".into(),
        };
        let rows = inventory(root.path(), Some(&runtime), &[mount], &[]).unwrap();
        assert_eq!(rows.len(), 1);
        assert!(rows[0].mountpoint.is_none() && dir.exists());
        assert!(list().is_empty() && !dir.exists() && source.exists());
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
            crate::temporary_directory().unwrap().join(format!("lurker-program-lookup-{}", std::process::id()));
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
        let dir = crate::temporary_fixture().unwrap();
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
    fn login_identity_reports_denied_and_invalid_fields() {
        let status = "Uid:\t1300 1300 1300 1300\nGid:\t100 100 100 100\nCapInh: 0\nCapPrm: 0\nCapEff: 0\n";
        assert!(login_identity(status).is_ok());
        for (status, reason) in [
            (status.replace("1300", "0"), "Uid=0/0/0/0"),
            (status.replacen("100", "10", 1), "Gid=10/100/100/100"),
            (status.replace("CapPrm: 0", "CapPrm: 10"), "CapPrm=0x10"),
            (String::new(), "missing Uid"),
            (status.replace("CapEff: 0", "CapEff: invalid"), "invalid CapEff"),
            (status.replace("1300 1300 1300 1300", "1300 1300 1300"), "invalid Uid"),
        ] {
            let error = login_identity(&status).unwrap_err();
            assert!(error.message.contains(reason), "{}", error.message);
        }
    }

    #[test]
    fn login_identity_distinguishes_inheritable_from_usable_capabilities() {
        let status = "Name:\tlurker-desktop\nUid:\t1201\t1201\t1201\t1201\nGid:\t1201\t1201\t1201\t1201\nCapInh:\t0000000800000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n";
        assert_eq!(login_identity(status).unwrap(), rustix::thread::CapabilitySet::WAKE_ALARM.bits());
        for name in ["CapPrm", "CapEff"] {
            let changed = status.replace(
                &format!("{name}:\t0000000000000000"),
                &format!("{name}:\t0000000000800000"),
            );
            let error = login_identity(&changed).unwrap_err();
            assert!(error.message.contains(&format!("{name}=0x800000")), "{}", error.message);
        }
    }

    #[test]
    fn readiness_probes_bound_output_and_reject_old_protocols() {
        let dir = crate::temporary_fixture().unwrap();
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
    fn filesystem_helper_follows_the_installed_prefix() {
        for prefix in ["/usr/lib/lurker", "/opt/lurker"] {
            let prefix = Path::new(prefix);
            assert_eq!(
                packaged_filesystem(&prefix.join("bin/lurker")),
                Some(prefix.join("libexec/lurker/filesystems/lurker-fs"))
            );
        }
        assert!(packaged_filesystem(Path::new("/tmp/target/debug/lurker")).is_none());
    }

    #[test]
    fn independent_overrides_and_legacy_layout_are_login_user_inputs() {
        let directory =
            crate::temporary_directory().unwrap().join(format!("lurker-split-helpers-{}", std::process::id()));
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
        let directory = crate::temporary_directory().unwrap().join(format!(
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
        let directory = crate::temporary_directory().unwrap().join(format!(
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
        let directory = crate::temporary_directory().unwrap().join(format!(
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
    Ok(Tools::for_operation(Some(VolumeType::Veracrypt), false)?.crypto)
}

/// Check installed login-user prerequisites without creating state or opening storage.
/// Root never resolves or executes user-configured helper probes.
pub fn unprivileged_veracrypt_readiness() -> AppResult<()> {
    readiness(VolumeType::Veracrypt, true)
}

// Check real, effective, saved and filesystem IDs. Return any inheritable
// bits to discard. An empty permitted set also rules out ambient capabilities.
fn login_identity(status: &str) -> AppResult<u64> {
    let invalid = |name| AppError::new(format!(
        "Cannot check unprivileged process identity: invalid {name} in /proc/thread-self/status."
    ));
    let field = |name: &str| {
        let prefix = format!("{name}:");
        status.lines().find_map(|line| line.strip_prefix(prefix.as_str()))
            .ok_or_else(|| AppError::new(format!(
                "Cannot check unprivileged process identity: missing {name} in /proc/thread-self/status."
            )))
    };
    for name in ["Uid", "Gid"] {
        let ids = field(name)?.split_ascii_whitespace().map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>().map_err(|_| invalid(name))?;
        if ids.len() != 4 {
            return Err(invalid(name));
        }
        if ids[0] == 0 || ids.iter().any(|id| *id != ids[0]) {
            return Err(AppError::new(format!(
                "Unprivileged mode is blocked by {name}={}/{}/{}/{} (real/effective/saved/filesystem) in this process.",
                ids[0], ids[1], ids[2], ids[3]
            )));
        }
    }
    let capability = |name| {
        u64::from_str_radix(field(name)?.trim(), 16).map_err(|_| invalid(name))
    };
    for name in ["CapEff", "CapPrm"] {
        let bits = capability(name)?;
        if bits != 0 {
            return Err(AppError::new(format!(
                "Unprivileged mode is blocked by {name}=0x{bits:x} in this process."
            )));
        }
    }
    capability("CapInh")
}

fn require_login_user() -> AppResult<()> {
    use rustix::thread::{set_capabilities, CapabilitySet, CapabilitySets};

    if crate::effective_uid() == 0 {
        return Err(AppError::new(
            "Unprivileged mode must run as your login user, without sudo.",
        ));
    }
    let status = fs::read_to_string("/proc/thread-self/status")
        .map_err(|e| AppError::io("Cannot read /proc/thread-self/status to check unprivileged process identity", e))?;
    if login_identity(&status)? != 0 {
        // Desktop sessions can pass on CAP_WAKE_ALARM. Drop inheritable bits
        // on this thread before it probes or launches any vault helper.
        let empty = CapabilitySet::empty();
        set_capabilities(None, CapabilitySets {
            effective: empty,
            permitted: empty,
            inheritable: empty,
        }).map_err(|e| AppError::io("Cannot clear inheritable capabilities for this vault", e.into()))?;
    }
    Ok(())
}

pub(crate) fn readiness(kind: VolumeType, needs_filesystem: bool) -> AppResult<()> {
    Tools::for_operation(Some(kind), needs_filesystem).map(|_| ())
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
        let packaged = std::env::current_exe()
            .ok()
            .and_then(|exe| packaged_filesystem(&exe));
        packaged.iter().chain(host_candidates)
            .find_map(|path| crate::trusted_privileged_executable(path).ok())
            .ok_or_else(|| AppError::new("Filesystem helper is missing. Install the Lurker package with protocol-5 lurker-fs."))?
    };
    if !executable(&filesystem) {
        return Err(AppError::new(
            "Configured host filesystem helper is not executable.",
        ));
    }
    Ok(filesystem)
}

fn packaged_filesystem(exe: &Path) -> Option<PathBuf> {
    let bin = exe.parent()?;
    if bin.file_name()? != "bin" {
        return None;
    }
    Some(bin.parent()?.join("libexec/lurker/filesystems/lurker-fs"))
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
    // An ordinary close only needs fusermount3. Journal recovery may need
    // the filesystem driver, but never reopens crypto or accepts credentials.
    fn for_operation(crypto: Option<VolumeType>, needs_filesystem: bool) -> AppResult<Self> {
        require_login_user()?;
        let mut tools = Self {
            crypto: PathBuf::new(),
            filesystem: PathBuf::new(),
            fusermount: crate::trusted_system_executable("fusermount3")?,
        };
        let legacy = std::env::var_os("LURKER_USERSPACE_DIR").map(PathBuf::from);
        if let Some(kind) = crypto {
            // SAFETY: access checks the calling user's permissions without opening FUSE.
            if unsafe { libc::access(c"/dev/fuse".as_ptr(), libc::R_OK | libc::W_OK) } != 0 {
                return Err(AppError::new("Login-user vaults require access to /dev/fuse."));
            }
            let mut directories = Vec::new();
            if let Some(path) = &legacy {
                directories.push(path.clone());
            } else {
                if let Ok(exe) = std::env::current_exe() {
                    if let Some(parent) = exe.parent() {
                        directories.push(parent.join("backends"));
                        directories.push(parent.join("../libexec/lurker/backends"));
                        directories.push(parent.join("userspace"));
                    }
                }
                directories.push("/usr/lib/lurker/backends".into());
                directories.push("/usr/lib/lurker/userspace".into());
            }
            let (path, version) = match kind {
                VolumeType::Luks1 | VolumeType::Luks => {
                    let helper = directories.iter().map(|p| p.join("lurker-luks"))
                        .find(|p| executable(p))
                        .ok_or_else(|| AppError::new("Missing private LUKS sector provider."))?;
                    luks::check_host()?;
                    (helper, LUKS_HELPER_VERSION)
                }
                VolumeType::Veracrypt | VolumeType::Auto => (crypto_path(&directories)?, CRYPTO_HELPER_VERSION),
                _ => return Err(AppError::new("Unsupported login-user vault provider.")),
            };
            probe_helper(&path, version)?;
            tools.crypto = path;
        }
        if needs_filesystem {
            let host_candidates = [
                "/usr/local/libexec/lurker-fs",
                "/usr/local/bin/lurker-fs",
                "/usr/libexec/lurker-fs",
                "/usr/bin/lurker-fs",
            ].map(PathBuf::from);
            tools.filesystem = filesystem_path(
                std::env::var_os("LURKER_FILESYSTEM_HELPER").map(PathBuf::from),
                legacy.as_deref(),
                &host_candidates,
            )?;
            probe_helper(&tools.filesystem, FILESYSTEM_HELPER_VERSION)?;
        }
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

fn private_fuse(mount: &MountInfo, provider: &str) -> bool {
    mount.private_fuse_uid == Some(crate::effective_uid())
        && mount.fs_type.strip_prefix("fuse.") == Some(provider)
        && mount.source.as_deref() == Some(Path::new(provider))
}

fn owns_raw(dir: &Path, session: &Session, mount: &MountInfo) -> AppResult<bool> {
    if session.raw_mount_id != Some(mount.mount_id) {
        return Ok(false);
    }
    match session.provider {
        Provider::Veracrypt4 => Ok(private_fuse(mount, "veracrypt")),
        _ => luks::owns_mount(dir, mount, session.readonly),
    }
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
    let pin = keyfile.map(crate::credentials::pin_keyfile).transpose()?;
    open_veracrypt(tools, dir, session, secret, pin.as_ref())
}

fn open_veracrypt(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    secret: &str,
    keyfile: Option<&File>,
) -> AppResult<()> {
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
    args[key_index] = crate::credentials::veracrypt_keyfile_arg(keyfile);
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
    session.raw_mount_id = mount_at(session.provider.raw(dir).parent().unwrap())?
        .filter(|m| private_fuse(m, "veracrypt"))
        .map(|m| m.mount_id);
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
    let file = tempfile::NamedTempFile::new_in(crate::temporary_directory().unwrap()).unwrap();
    let path = file.path();
    let file = file.as_file();
    file.set_len(128 * 1024).unwrap();
    assert!(filesystem_type(path).is_err());
    file.write_all_at(b"_BHRfS_M", 65536 + 64).unwrap();
    assert_eq!(filesystem_type(path).unwrap(), "btrfs");
    assert!(check_filesystem("btrfs", Some(Btrfs), None).is_ok());
    assert!(check_filesystem("btrfs", Some(Ext4), None).is_err());
    assert!(check_filesystem("btrfs", None, Some("xfs")).is_err());
    assert!(check_filesystem("btrfs", None, Some("btrfs")).is_ok());
    assert!(check_filesystem("ext4", None, None).is_ok());
    file.write_all_at(&[0x53, 0xef], 1024 + 56).unwrap();
    assert!(filesystem_type(path).unwrap_err().message.contains("Conflicting"));
}

fn start_filesystem(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    initialize: Option<crate::CreateFilesystem>,
) -> AppResult<Child> {
    let filesystem = filesystem_type(&session.provider.raw(dir))?;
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
        if let Some(mount) = mount_at(&session.mountpoint)? {
            if !private_fuse(&mount, "lurker-fs")
                || session.filesystem_mount_id.is_some_and(|id| id != mount.mount_id)
            {
                return Err(AppError::new("Unexpected filesystem mount or unsafe FUSE permissions."));
            }
            session.filesystem_mount_id = Some(mount.mount_id);
            if ready.exists() {
                save_session(dir, session)?;
                if mount.readonly != session.readonly {
                    return Err(AppError::new("The filesystem mounted with unexpected access."));
                }
                return Ok(child);
            }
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

fn drain_filesystem(tools: &Tools, dir: &Path, session: &Session) -> AppResult<()> {
    if let Some(mount) = mount_at(&session.mountpoint)? {
        if session.filesystem_mount_id != Some(mount.mount_id) || !private_fuse(&mount, "lurker-fs") {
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
                return Err(AppError::new("Filesystem is still flushing. The encrypted image remains open. To lock it, retry close by source after flushing finishes."));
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
    Ok(())
}

fn close_session(tools: &Tools, dir: &Path, session: &Session) -> AppResult<()> {
    drain_filesystem(tools, dir, session)?;
    let raw = session.provider.raw(dir);
    if let Some(mount) = mount_at(raw.parent().unwrap())? {
        if !owns_raw(dir, session, &mount)? {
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

fn validate_source(source: &Path, kind: VolumeType) -> AppResult<(PathBuf, File)> {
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
    Ok((source, file))
}

#[test]
fn user_source_header_is_bound_to_the_selected_provider() {
    let dir = crate::temporary_fixture().unwrap();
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

// A loop retains an open backing file, even after rename or unlink. A write
// lease proves this fresh open is the only one. Release it immediately and
// let the worker repeat the check under its lifetime flock.
fn sole_open(file: &File) -> AppResult<bool> {
    const F_SETSIG: libc::c_int = 10; // Linux x86-64 <asm/fcntl.h>
    let fd = file.as_raw_fd();
    // SAFETY: all calls take integer arguments on our live descriptor. Route
    // racing lease breaks to normally ignored SIGURG instead of fatal SIGIO.
    unsafe {
        if libc::fcntl(fd, F_SETSIG, libc::SIGURG) < 0
            || libc::fcntl(fd, libc::F_SETLEASE, libc::F_WRLCK) < 0
        {
            return Ok(false);
        }
        if libc::fcntl(fd, libc::F_SETLEASE, libc::F_UNLCK) < 0 {
            return Err(AppError::io("Release container lease", std::io::Error::last_os_error()));
        }
    }
    Ok(true)
}

#[test]
fn exclusive_probe_sees_open_aliases_even_after_unlink() {
    let dir = crate::temporary_fixture().unwrap();
    let path = dir.path().join("container");
    let alias = dir.path().join("alias");
    let file = File::create_new(&path).unwrap();
    file.set_len(1024 * 1024).unwrap();
    let mut staged = staging::Staged::from_creator(&path, Some(file), 1).unwrap();
    staged.pin_for_worker().unwrap();
    let source = crate::linux_source::lock_file_source(&path).unwrap();
    assert!(sole_open(&source).unwrap());
    for writable in [false, true] {
        fs::hard_link(&path, &alias).unwrap();
        let other = OpenOptions::new().read(true).write(writable)
            .custom_flags(libc::O_NONBLOCK).open(&alias).unwrap();
        assert!(!sole_open(&source).unwrap());
        fs::remove_file(&alias).unwrap();
        assert!(!sole_open(&source).unwrap());
        drop(other);
        assert!(sole_open(&source).unwrap());
    }
    assert!(crate::linux_source::lock_file_source(&path).is_err());
}

fn assert_unused(runtime: &Runtime, source: &Path, file: Option<&File>) -> AppResult<()> {
    let identity = file.map(File::metadata).transpose()
        .map_err(|e| AppError::io("Inspect container identity", e))?
        .map(|m| (m.dev(), m.ino()));
    for (_, session) in runtime.sessions()? {
        if session.source == source
            || identity == Some((session.source_device, session.source_inode))
        {
            return Err(AppError::new(
                "Container has an active userspace session. Unmount it first.",
            ));
        }
    }
    if let Some(file) = file {
        if sole_open(file)? {
            return Ok(());
        }
        // A backup reader, shared ownership or lack of lease support can
        // prevent the proof. Require the full loop identity check in that case.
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
            let metadata = fs::metadata(path).map_err(|error| AppError::io(
                format!("Cannot rule out a container attachment on {}", entry.file_name().to_string_lossy()),
                error,
            ))?;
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
    let (source, file) = validate_source(&c.source, c.volume_type)?;
    assert_unused(runtime, &source, Some(&file))?;
    drop(file);
    let secret = if c.keyfile.is_some() {
        Zeroizing::new(String::new())
    } else {
        passphrase(c.passphrase.take(), false)?
    };
    if c.open_only {
        // No filesystem worker or recovery journal is needed for a raw view.
        let (dir, mut session) = runtime.reserve(&source, Some((&runtime.path.join("unmounted"), false)), c.readonly, Provider::for_method(c.volume_type)?, Some(&c))?;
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
    let (dir, mut session) = runtime.reserve(&source, Some((&mountpoint, created)), c.readonly, Provider::for_method(c.volume_type)?, Some(&c))?;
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

// Reuse the live crypto worker. A failed drain leaves the journal intact for close.
pub(crate) fn change_session(row: &ActiveVolume, destination: Option<&Path>) -> AppResult<()> {
    require_login_user()?;
    let runtime = Runtime::lock()?;
    let (dir, mut session) = matching_session(&runtime.path, row.source(), true)?
        .ok_or_else(|| AppError::new("Login-user vault is no longer open."))?;
    let raw = session.provider.raw(&dir);
    let mount = mount_at(raw.parent().unwrap())?
        .ok_or_else(|| AppError::new("Decrypted image is no longer available."))?;
    if raw != row.mapper_path || !owns_raw(&dir, &session, &mount)? {
        return Err(AppError::new("Decrypted image changed. Refresh sessions."));
    }
    let tools = Tools::for_operation(None, destination.is_some())?;
    if let Some(path) = destination {
        if session.filesystem_mount_id.is_some() && mount_at(&session.mountpoint)?.is_none() {
            drain_filesystem(&tools, &dir, &session)?;
            reset_view(&runtime, &dir, &mut session)?;
        }
        if session.filesystem_mount_id.is_some() || session.process.is_some() || needs_recovery(&dir)? {
            return Err(AppError::new("Close the previous filesystem session before mounting again."));
        }
        let path = absolute_path(path)?;
        if path.starts_with(&runtime.path) || mount_at(&path)?.is_some()
            || fs::read_dir(&path).map_err(|e| AppError::io("Inspect mountpoint", e))?.next().is_some()
        {
            return Err(AppError::new("Choose an empty, unmounted directory outside session storage."));
        }
        session.mountpoint = path;
        save_session(&dir, &session)?;
        start_filesystem(&tools, &dir, &mut session, None)?;
    } else {
        if row.mountpoint.as_ref() != Some(&session.mountpoint) || session.filesystem_mount_id.is_none() {
            return Err(AppError::new("The filesystem mount changed. Refresh sessions."));
        }
        drain_filesystem(&tools, &dir, &session)?;
        reset_view(&runtime, &dir, &mut session)?;
    }
    Ok(())
}

fn reset_view(runtime: &Runtime, dir: &Path, session: &mut Session) -> AppResult<()> {
    if session.created_mountpoint {
        let _ = fs::remove_dir(&session.mountpoint);
    }
    for marker in ["ready", "recovering", "stopped"] {
        match fs::remove_file(dir.join(marker)) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(AppError::io("Clear filesystem acknowledgement", e)),
        }
    }
    session.process = None;
    session.filesystem_mount_id = None;
    session.created_mountpoint = false;
    session.mountpoint = runtime.path.join("unmounted");
    save_session(dir, session)
}

#[test]
fn drained_view_can_mount_again_without_old_worker_receipts() {
    let root = crate::temporary_fixture().unwrap();
    let source = root.path().join("source");
    let runtime = Runtime { path: root.path().into(), _lock: File::create(&source).unwrap() };
    let (dir, mut s) = runtime.reserve(&source, None, false, Provider::Veracrypt4, None).unwrap();
    s.raw_mount_id = Some(5);
    s.filesystem_mount_id = Some(6);
    s.process = process_identity(std::process::id());
    for marker in ["ready", "stopped", "recovering"] {
        fs::write(dir.join(marker), b"stopped\n").unwrap();
    }
    reset_view(&runtime, &dir, &mut s).unwrap();
    let saved = runtime.sessions().unwrap().pop().unwrap().1;
    assert_eq!(saved.raw_mount_id, Some(5));
    assert!(saved.process.is_none() && saved.filesystem_mount_id.is_none());
    assert!(!needs_recovery(&dir).unwrap());
    assert_eq!(shutdown_state(&dir).unwrap(), ShutdownState::Unacknowledged);
}

fn unmount(
    runtime: &Runtime,
    tools: &Tools,
    c: UnmountCommand,
    output: Output,
    source_only: bool,
) -> AppResult<()> {
    let (dir, session) = &matching_session(&runtime.path, &c.target, source_only)?
        .ok_or_else(|| AppError::new("Target does not identify an active login-user vault."))?;
    if c.volume_type != VolumeType::Auto && c.volume_type != session.provider.method() {
        return Err(AppError::new("Method does not match the recorded login-user provider."));
    }
    if let Err(error) = close_session(tools, dir, session) {
        // A dead driver cannot flush its lost buffers. Recover its on-disk
        // journal through a new normal-user driver, then require a clean close.
        // Keep both the raw mount and recovery marker on any failure.
        let raw_mount = mount_at(session.provider.raw(dir).parent().unwrap())?;
        if !needs_recovery(dir)?
            || mount_at(&session.mountpoint)?.is_some()
            || session.process.as_ref().is_some_and(process_alive)
            || !matches!(&raw_mount, Some(m) if owns_raw(dir, session, m)?)
        {
            return Err(error);
        }
        output.warn("The filesystem stopped unexpectedly. Recovering its journal before closing the encrypted image.");
        let backends = Tools::for_operation(None, true)?;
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
    let dir = crate::temporary_fixture().unwrap();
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
    let size = crate::size::size_gb_to_mib(
        c.size_gb
            .as_deref()
            .ok_or_else(|| AppError::new("File container size is required."))?,
    )?;
    let filesystem = c.filesystem.unwrap_or(crate::api::CreateFilesystem::Btrfs);
    crate::vault_modes::admit(crate::actions::Action::Create, c.volume_type, PrivilegeMode::Unprivileged, Some(filesystem))?;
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
    assert_unused(runtime, &target, existing_source_guard.as_ref())?;
    let secret = if c.keyfile.is_some() {
        Zeroizing::new(String::new())
    } else {
        passphrase(c.passphrase.take(), true)?
    };
    let area = staging::Directory::new(&target)?;
    let staging = &area.path;
    let veracrypt = c.volume_type == VolumeType::Veracrypt;
    let temporary = staging.join("container");
    let mut clean = true;
    let result = (|| {
        let mut credential = None;
        let mut sector_size = 512;
        let mut vc_key = None;
        let formatted = if veracrypt {
            output.msg2("Creating VeraCrypt container without elevation");
            vc_key = c.keyfile.as_deref().map(crate::credentials::pin_keyfile).transpose()?;
            let mut args = crate::workflow::userspace_veracrypt_create_args(
                c.cipher, size, crate::credentials::veracrypt_keyfile_arg(vc_key.as_ref()),
            );
            args.push(area.creator_path().into_os_string());
            checked(
                Command::new(&tools.crypto).args(&args),
                Some(&secret),
                Some(staging),
            )?;
            None
        } else {
            output.msg2("Initializing a private LUKS file without elevation");
            let file = crate::workflow::write_random_file(&output, &area.creator_path(), size)?;
            let bytes = luks::credential(&secret, c.keyfile.as_deref())?;
            sector_size = luks::format(&file, &temporary, size, &c, &bytes)?;
            if sector_size == 4096 && filesystem == crate::CreateFilesystem::Fat32 && size < 280 {
                return Err(AppError::new("FAT32 on a 4 KiB LUKS2 volume requires at least 280 MiB."));
            }
            credential = Some(bytes);
            Some(file)
        };
        let mut pinned = staging::Staged::from_creator(&temporary, formatted, size)?;
        pinned.pin_for_worker()?;
        let (dir, mut session) = runtime.reserve(
            &temporary, None, false, Provider::for_method(c.volume_type)?, None,
        )?;
        let init_mount = session.mountpoint.clone();
        let identity = (session.source_device, session.source_inode);
        let prepared = (|| {
            pinned.verify(&temporary, Some(identity))?;
            if let Some(bytes) = credential.take() {
                luks::serve(tools, &dir, &mut session, &bytes)?;
            } else {
                open_veracrypt(tools, &dir, &mut session, &secret, vc_key.as_ref())?;
            }
            drop(vc_key);
            drop(secret);
            // Keep the formatter's mount-table lookups inside our private session.
            let args = crate::system::linux_format_args(
                filesystem,
                crate::new_filesystem::invoking_owner()?,
            );
            checked(
                Command::new(&formatter)
                    .args(&args)
                    .args(luks::formatter_options(filesystem, sector_size))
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
        // A failed close is not permission to retry an uncertain teardown.
        let closed = close_session(tools, &dir, &session);
        if let Err(error) = &closed {
            clean = false;
            output.warn(&format!(
                "Container staging retained for recovery at {}: {}",
                staging.display(), error.message
            ));
        }
        prepared?;
        closed?;
        // The VeraCrypt worker may still hold the backing file after unmount.
        let wait = if veracrypt { DRAIN_TIMEOUT } else { Duration::ZERO };
        if let Err(error) = pinned.prepare_publication(&temporary, identity, wait) {
            clean = false;
            output.warn(&format!("Container staging retained for recovery at {}", staging.display()));
            return Err(error);
        }
        // Both names can change during the wait. Hold the staged lock through
        // these final checks, atomic publication and the parent directory sync.
        assert_unused(runtime, &target, existing_source_guard.as_ref())?;
        assert_create_target(&target, c.force)?;
        pinned.verify(&temporary, Some(identity))?;
        area.publish(&pinned.file, &target, c.force, existing_source_guard.as_ref())
    })();
    if clean {
        area.cleanup();
    }
    result?;
    output.msg2(&format!(
        "Created {} ({}, {}, {}) without elevation",
        target.display(),
        crate::actions::method_name(c.volume_type),
        filesystem.as_str(),
        c.cipher
    ));
    Ok(())
}

/// Only an exact source, its inode, or its actual mounted view can select a
/// session. Recheck under the operation lock before acting on the result.
fn matching_session(
    runtime: &Path,
    target: &Path,
    source_only: bool,
) -> AppResult<Option<(PathBuf, Session)>> {
    let expanded = expand(target)?;
    let target = absolute_path(&expanded).unwrap_or(expanded);
    let identity = fs::metadata(&target).ok().map(|m| (m.dev(), m.ino()));
    let mut selected = None;
    for (dir, session) in sessions_in(runtime)? {
        let original = (session.source_device, session.source_inode);
        if session.source == target && identity.is_some_and(|id| id != original) {
            return Err(AppError::new("Container was replaced. Refusing ambiguous close."));
        }
        let view = session.provider.raw(&dir) == target
            || (session.filesystem_mount_id.is_some() && session.mountpoint == target);
        if session.source == target || identity == Some(original) || (!source_only && view) {
            if selected.replace((dir, session)).is_some() {
                return Err(AppError::new("Target matches multiple login-user vaults."));
            }
        }
    }
    Ok(selected)
}

pub(crate) fn owner(target: &Path) -> AppResult<Option<VolumeType>> {
    let path = runtime_path()?;
    if !path.exists() {
        return Ok(None);
    }
    secure_directory(&path)?;
    Ok(matching_session(&path, target, false)?.map(|(_, s)| s.provider.method()))
}

pub(crate) fn selected_volumes(selected: &[PathBuf]) -> AppResult<Vec<ActiveVolume>> {
    if crate::effective_uid() == 0 {
        return Ok(Vec::new());
    }
    let path = runtime_path()?;
    if !path.exists() {
        return Ok(Vec::new());
    }
    secure_directory(&path)?;
    // Never reclaim a reservation while another operation is starting a worker.
    let lock = Runtime::lock().ok();
    inventory(&path, lock.as_ref(), &read_mountinfo()?, selected)
}

fn inventory(path: &Path, lock: Option<&Runtime>, mounts: &[MountInfo], selected: &[PathBuf]) -> AppResult<Vec<ActiveVolume>> {
    let mut result = Vec::new();
    for (dir, session) in sessions_in(path)? {
        if !selected.is_empty() && !selected.contains(&session.source) { continue; }
        let raw_open = mounts.iter().any(|m| {
            Some(m.mount_id) == session.raw_mount_id
                && m.mount_point == session.provider.raw(&dir).parent().unwrap()
        });
        let mounted = mounts.iter().find(|m| {
            Some(m.mount_id) == session.filesystem_mount_id && m.mount_point == session.mountpoint
        });
        if !raw_open && mounted.is_none() {
            if lock.is_some()
                && !mounts.iter().any(|m| m.mount_point.starts_with(&dir) || m.mount_point == session.mountpoint)
                && !session.process.as_ref().is_some_and(process_alive)
                && !session.crypto_process.as_ref().is_some_and(process_alive)
            {
                fs::remove_dir_all(&dir).map_err(|e| AppError::io("Remove stale vault session", e))?;
            }
            continue;
        }
        result.push(ActiveVolume {
            method: crate::actions::method_name(session.provider.method()).into(),
            suspended: false,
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
        CommandAction::Unmount(c) => {
            if (c.volume_type == VolumeType::Auto || crate::vault_modes::eligible("linux", c.volume_type))
                && owner(&c.target)?.is_some()
            {
                return Err(AppError::new("Mode does not match the active file vault owner."));
            }
            return Ok(());
        }
        CommandAction::Keyslots(c) => &c.source,
    };
    let source = absolute_path(&expand(source)?)?;
    let identity = fs::metadata(&source).ok().map(|m| (m.dev(), m.ino()));
    for (_, s) in sessions_in(&runtime_path()?)? {
        if s.source == source || identity == Some((s.source_device, s.source_inode)) {
            return Err(AppError::new("Container has an active unprivileged session. Close it before using the privileged route."));
        }
    }
    Ok(())
}
