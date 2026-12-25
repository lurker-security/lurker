use crate::model::{CreateCipher, PrivilegeMode, SourceKind, VolumeType};
use crate::output::OutputEntry;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum CommandAction {
    Create(CreateCommand),
    Mount(MountCommand),
    Unmount(UnmountCommand),
    Keyslots(KeyslotsCommand),
}

impl CommandAction {
    pub fn volume_type(&self) -> VolumeType {
        match self {
            Self::Create(c) => c.volume_type,
            Self::Mount(c) => c.volume_type,
            Self::Unmount(c) => c.volume_type,
            Self::Keyslots(_) => VolumeType::Luks,
        }
    }

    pub fn privilege_mode(&self) -> PrivilegeMode {
        match self {
            Self::Create(c) => c.privilege_mode,
            Self::Mount(c) => c.privilege_mode,
            Self::Unmount(c) => c.privilege_mode,
            Self::Keyslots(c) => c.privilege_mode,
        }
    }

    pub fn with_privilege_mode(mut self, mode: PrivilegeMode) -> Self {
        match &mut self {
            Self::Create(c) => c.privilege_mode = mode,
            Self::Mount(c) => c.privilege_mode = mode,
            Self::Unmount(c) => c.privilege_mode = mode,
            Self::Keyslots(c) => c.privilege_mode = mode,
        }
        self
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateCommand {
    #[serde(default)]
    pub privilege_mode: PrivilegeMode,
    pub target: PathBuf,
    pub size_gb: Option<String>,
    pub force: bool,
    pub source_kind: SourceKind,
    pub volume_type: VolumeType,
    #[serde(default, alias = "luks_cipher")]
    pub cipher: CreateCipher,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filesystem: Option<CreateFilesystem>,
    pub passphrase: Option<String>,
    #[serde(default)]
    pub keyfile: Option<PathBuf>,
}

impl CreateCommand {
    pub fn validate_filesystem(&self, os: &str) -> crate::AppResult<()> {
        let Some(filesystem) = self.filesystem else {
            return Ok(());
        };
        filesystem.require_stable(os)?;
        let native_device = self.source_kind == SourceKind::Block
            && self.privilege_mode == PrivilegeMode::Privileged
            && ((os == "linux"
                && matches!(
                    self.volume_type,
                    VolumeType::Luks | VolumeType::Luks1 | VolumeType::Veracrypt
                ))
                || (os == "macos" && self.volume_type == VolumeType::Veracrypt)
                || (os == "openbsd"
                    && matches!(
                        self.volume_type,
                        VolumeType::Softraid | VolumeType::Veracrypt
                    ))
                || (os == "freebsd"
                    && matches!(self.volume_type, VolumeType::Geli | VolumeType::Veracrypt))
                || (os == "dragonfly"
                    && matches!(self.volume_type, VolumeType::Luks1 | VolumeType::Veracrypt))
                || (os == "netbsd" && self.volume_type == VolumeType::Cgd));
        if !matches!(
            os,
            "linux" | "macos" | "freebsd" | "openbsd" | "netbsd" | "dragonfly"
        ) || (self.source_kind != SourceKind::File && !native_device)
            || self.volume_type.is_directory()
        {
            return Err(crate::AppError::new(
                "Filesystem selection requires a supported encrypted file container or native device route.",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CreateFilesystem {
    Ext4,
    Btrfs,
    Xfs,
    Apfs,
    Ufs1,
    Ufs2,
    Hammer2,
    Ntfs,
    Exfat,
    Zfs,
    Fat32,
}

impl CreateFilesystem {
    // Keep the stable allowlist and presentation order in one place.
    fn stable(os: &str) -> &'static [Self] {
        use CreateFilesystem::*;
        match os {
            "linux" => &[Btrfs, Ext4, Xfs, Ntfs, Exfat, Fat32, Zfs],
            "macos" => &[Apfs, Exfat, Fat32, Ntfs, Zfs, Btrfs, Xfs],
            "freebsd" => &[Ufs2, Ufs1, Ext4, Btrfs, Xfs, Ntfs, Exfat, Zfs],
            "openbsd" => &[Ufs2, Ufs1, Ntfs, Exfat],
            "netbsd" => &[Ufs2, Ufs1, Fat32, Ntfs, Exfat, Hammer2, Zfs],
            "dragonfly" => &[Ufs1, Hammer2, Fat32],
            _ => &[],
        }
    }

    /// Writable inner formats for the destination. The first entry is the
    /// native default, even when its optional host tools are missing.
    pub fn for_vault(os: &str, method: VolumeType, target: SourceKind) -> Vec<Self> {
        use CreateFilesystem::*;
        if !method.supports_platform(os)
            || method.is_directory()
            || method == VolumeType::Auto
            || target == SourceKind::Directory
        {
            return vec![];
        }
        let mut formats = Self::stable(os).to_vec();
        match (os, method, target) {
            ("macos", VolumeType::Apple, SourceKind::Block) => formats.retain(|&f| f == Apfs),
            ("macos", VolumeType::Apple, _) => formats.retain(|f| !matches!(f, Btrfs | Xfs)),
            ("macos", VolumeType::Veracrypt, SourceKind::Block) => formats.retain(|&f| f == Exfat),
            ("macos", VolumeType::Veracrypt, _) => formats.sort_by_key(|&f| f != Exfat),
            ("dragonfly", VolumeType::Veracrypt, _) => formats.sort_by_key(|&f| f != Hammer2),
            ("dragonfly", _, _) => formats.retain(|&f| f != Fat32),
            _ => {}
        }
        formats
    }

    /// Stable release boundary. Native adapters further restrict each route.
    pub(crate) fn require_stable(self, os: &str) -> crate::AppResult<()> {
        if Self::stable(os).contains(&self) {
            Ok(())
        } else {
            Err(crate::AppError::new(format!(
                "{} is unavailable in stable builds on {os}.",
                self.as_str()
            )))
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "ext4" => Some(Self::Ext4),
            "btrfs" => Some(Self::Btrfs),
            "xfs" => Some(Self::Xfs),
            "apfs" => Some(Self::Apfs),
            "ufs1" | "ffs1" => Some(Self::Ufs1),
            "ufs2" | "ffs2" => Some(Self::Ufs2),
            "hammer2" => Some(Self::Hammer2),
            "ntfs" => Some(Self::Ntfs),
            "exfat" => Some(Self::Exfat),
            "zfs" | "openzfs" => Some(Self::Zfs),
            "fat32" => Some(Self::Fat32),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ext4 => "ext4",
            Self::Btrfs => "btrfs",
            Self::Xfs => "xfs",
            Self::Apfs => "apfs",
            Self::Ufs1 => "ufs1",
            Self::Ufs2 => "ufs2",
            Self::Hammer2 => "hammer2",
            Self::Ntfs => "ntfs",
            Self::Exfat => "exfat",
            Self::Zfs => "zfs",
            Self::Fat32 => "fat32",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountCommand {
    /// The regular file selected before helper dispatch, independent of aliases.
    /// Legacy commands and device requests omit this additional constraint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_identity: Option<(u64, u64)>,
    #[serde(default)]
    pub open_only: bool,
    #[serde(default)]
    pub privilege_mode: PrivilegeMode,
    pub source: PathBuf,
    pub mountpoint: PathBuf,
    pub tag: Option<String>,
    pub volume_type: VolumeType,
    pub passphrase: Option<String>,
    #[serde(default)]
    pub keyfile: Option<PathBuf>,
    /// Internal resolved capability / legacy request compatibility only.
    /// Frontends cannot select a read-only mode.
    #[doc(hidden)]
    #[serde(default, skip_serializing, deserialize_with = "legacy_readonly")]
    pub readonly: bool,
}

impl MountCommand {
    pub(crate) fn check_file_identity(&self, meta: &std::fs::Metadata) -> crate::AppResult<()> {
        use std::os::unix::fs::MetadataExt;
        if self.file_identity.is_some_and(|id| !meta.is_file() || id != (meta.dev(), meta.ino())) {
            return Err(crate::AppError::new("The selected vault file changed before unlock."));
        }
        Ok(())
    }
}

fn legacy_readonly<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        return Err(serde::de::Error::custom(
            "Read-only mode has been removed. Mount access follows filesystem/driver capability.",
        ));
    }
    Ok(false)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnmountCommand {
    /// An explicit --mode can only assert an existing file vault's owner.
    /// Carry that scope through authorization and recheck the actual session.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub assert_file_vault: bool,
    #[serde(default)]
    pub force: bool,
    #[serde(default)]
    pub privilege_mode: PrivilegeMode,
    pub target: PathBuf,
    pub tag: Option<String>,
    pub volume_type: VolumeType,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyslotOperation {
    List,
    Add,
    Remove,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyslotsCommand {
    #[serde(default)]
    pub privilege_mode: PrivilegeMode,
    pub source: PathBuf,
    pub operation: KeyslotOperation,
    #[serde(default)]
    pub slot: Option<u8>,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default)]
    pub keyfile: Option<PathBuf>,
    #[serde(default)]
    pub new_passphrase: Option<String>,
    #[serde(default)]
    pub new_keyfile: Option<PathBuf>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ToolStatus {
    pub name: String,
    pub path: Option<PathBuf>,
    pub required: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SystemProbe {
    pub is_root: bool,
    pub tools: Vec<ToolStatus>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveVolume {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub suspended: bool,
    /// Session inventory records are observations. Absence is never authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default = "unknown_authority")]
    pub privilege_mode: PrivilegeMode,
    #[serde(default)]
    pub source_path: Option<PathBuf>,
    #[serde(default)]
    pub readonly: bool,
    pub mapper_name: String,
    pub mapper_path: PathBuf,
    pub mountpoint: Option<PathBuf>,
    pub filesystem_type: Option<String>,
}

#[test]
fn imported_session_without_authority_cannot_default_to_root() {
    let row: ActiveVolume = serde_json::from_str(
        r#"{"mapper_name":"legacy","mapper_path":"/example"}"#,
    ).unwrap();
    assert_eq!(row.privilege_mode, PrivilegeMode::Unknown);
    assert_eq!(PrivilegeMode::parse("unknown"), None);
}

fn unknown_authority() -> PrivilegeMode {
    PrivilegeMode::Unknown
}

/// Administrator-authorized native BSD sessions. The private registry remains
/// root-owned; login-user directory sessions are merged by the frontend.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NativeVolumeListResponse {
    pub ok: bool,
    pub volumes: Vec<ActiveVolume>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperationResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_update: Option<crate::SessionUpdate>,
    pub ok: bool,
    pub logs: Vec<OutputEntry>,
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_builds_exclude_experimental_filesystems() {
        use CreateFilesystem::*;
        for (os, excluded) in [
            ("linux", &[Ufs1, Ufs2, Hammer2, Apfs][..]),
            ("macos", &[Ufs2, Ext4]),
            ("freebsd", &[Hammer2, Apfs]),
            ("openbsd", &[Xfs, Apfs]),
            ("netbsd", &[Ext4]),
            ("dragonfly", &[Ext4, Ntfs, Exfat]),
        ] {
            for fs in excluded {
                assert!(fs.require_stable(os).is_err(), "{os} {fs:?}");
            }
        }
        assert!(Hammer2.require_stable("netbsd").is_ok());
        assert!(Ext4.require_stable("freebsd").is_ok());
    }

    #[test]
    fn macos_veracrypt_device_filesystem_uses_the_native_route() {
        let mut command: CreateCommand = serde_json::from_value(serde_json::json!({
            "target": "/dev/disk9s1", "source_kind": "block", "force": true,
            "volume_type": "veracrypt", "filesystem": "exfat", "passphrase": null,
            "size_gb": null
        }))
        .unwrap();
        assert!(command.validate_filesystem("macos").is_ok());
        command.privilege_mode = PrivilegeMode::Unprivileged;
        assert!(command.validate_filesystem("macos").is_err());
        command.privilege_mode = PrivilegeMode::Privileged;
        command.volume_type = VolumeType::Apple;
        assert!(command.validate_filesystem("macos").is_err());
    }

    #[test]
    fn filesystem_selection_accepts_privileged_bsd_physical_veracrypt() {
        let mut command: CreateCommand = serde_json::from_value(serde_json::json!({
            "target": "/dev/test-disk", "source_kind": "block", "force": true,
            "volume_type": "veracrypt", "filesystem": "ufs2", "passphrase": null,
            "size_gb": null
        }))
        .unwrap();
        for os in ["freebsd", "openbsd"] {
            command.privilege_mode = PrivilegeMode::Privileged;
            assert!(command.validate_filesystem(os).is_ok());
            command.privilege_mode = PrivilegeMode::Unprivileged;
            assert!(command.validate_filesystem(os).is_err());
        }
    }

    #[test]
    fn filesystem_selection_accepts_existing_native_device_routes() {
        let mut command: CreateCommand = serde_json::from_value(serde_json::json!({
            "target": "/dev/test-disk", "source_kind": "block", "force": true,
            "volume_type": "luks", "filesystem": "ext4", "passphrase": null,
            "size_gb": null
        }))
        .unwrap();
        for backend in [VolumeType::Luks, VolumeType::Luks1, VolumeType::Veracrypt] {
            command.volume_type = backend;
            assert!(command.validate_filesystem("linux").is_ok());
            command.privilege_mode = PrivilegeMode::Unprivileged;
            assert!(command.validate_filesystem("linux").is_err());
            command.privilege_mode = PrivilegeMode::Privileged;
        }
        command.volume_type = VolumeType::Apple;
        command.filesystem = None;
        assert!(command.validate_filesystem("macos").is_ok());
        command.filesystem = Some(CreateFilesystem::Apfs);
        assert!(command.validate_filesystem("macos").is_err());
        command.filesystem = Some(CreateFilesystem::Exfat);
        assert!(command.validate_filesystem("macos").is_err());
        command.volume_type = VolumeType::Cgd;
        command.filesystem = Some(CreateFilesystem::Ufs2);
        assert!(command.validate_filesystem("netbsd").is_ok());
        command.privilege_mode = PrivilegeMode::Unprivileged;
        assert!(command.validate_filesystem("netbsd").is_err());
        command.privilege_mode = PrivilegeMode::Privileged;
        command.volume_type = VolumeType::Gocryptfs;
        assert!(command.validate_filesystem("linux").is_err());
    }

    #[test]
    fn dragonfly_device_filesystem_selection_requires_qualified_privileged_backend() {
        let mut command: CreateCommand = serde_json::from_value(serde_json::json!({
            "target": "/dev/vbd0s1", "source_kind": "block", "force": true,
            "volume_type": "luks1", "filesystem": "ufs1", "passphrase": null,
            "size_gb": null
        }))
        .unwrap();
        for backend in [VolumeType::Luks1, VolumeType::Veracrypt] {
            command.volume_type = backend;
            for filesystem in [
                CreateFilesystem::Ufs1,
                CreateFilesystem::Hammer2,
            ] {
                command.filesystem = Some(filesystem);
                command.privilege_mode = PrivilegeMode::Privileged;
                assert!(command.validate_filesystem("dragonfly").is_ok());
                command.privilege_mode = PrivilegeMode::Unprivileged;
                assert!(command.validate_filesystem("dragonfly").is_err());
            }
        }
        command.privilege_mode = PrivilegeMode::Privileged;
        for backend in [
            VolumeType::Luks,
            VolumeType::Geli,
            VolumeType::Cgd,
            VolumeType::Gocryptfs,
            VolumeType::Cryfs,
        ] {
            command.volume_type = backend;
            assert!(command.validate_filesystem("dragonfly").is_err());
        }
    }

    #[test]
    fn freebsd_geli_device_filesystem_requires_privileged_native_route() {
        let mut command: CreateCommand = serde_json::from_value(serde_json::json!({
            "target": "/dev/test-data", "source_kind": "block", "force": true,
            "volume_type": "geli", "filesystem": "ufs2", "passphrase": null,
            "size_gb": null
        }))
        .unwrap();
        assert!(command.validate_filesystem("freebsd").is_ok());
        command.privilege_mode = PrivilegeMode::Unprivileged;
        assert!(command.validate_filesystem("freebsd").is_err());
        command.privilege_mode = PrivilegeMode::Privileged;
        command.volume_type = VolumeType::Pefs;
        assert!(command.validate_filesystem("freebsd").is_err());
    }

    #[test]
    fn older_requests_keep_privileged_behavior_and_mode_round_trips() {
        let value = serde_json::json!({"action":"mount", "source":"vault.hc", "mountpoint":"mnt",
            "tag":null, "volume_type":"auto", "passphrase":"  secret  ", "readonly":false});
        let command: CommandAction = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(command.privilege_mode(), PrivilegeMode::Privileged);
        let command = command.with_privilege_mode(PrivilegeMode::Unprivileged);
        let encoded = serde_json::to_value(command).unwrap();
        assert_eq!(encoded["privilege_mode"], "unprivileged");
        assert_eq!(encoded["passphrase"], "  secret  ");
        assert!(encoded.get("readonly").is_none());
        let roundtrip: CommandAction = serde_json::from_value(encoded).unwrap();
        assert_eq!(roundtrip.privilege_mode(), PrivilegeMode::Unprivileged);
        let mut invalid = value;
        invalid["privilege_mode"] = "invalid".into();
        assert!(serde_json::from_value::<CommandAction>(invalid).is_err());
    }

    #[test]
    fn removed_readonly_request_is_rejected_instead_of_silently_mounting_writable() {
        let value = serde_json::json!({"action":"mount", "source":"vault.hc", "mountpoint":"mnt",
            "tag":null, "volume_type":"auto", "passphrase":null, "readonly":true});
        let error = serde_json::from_value::<CommandAction>(value).unwrap_err();
        assert!(error
            .to_string()
            .contains("Read-only mode has been removed"));
    }
}
