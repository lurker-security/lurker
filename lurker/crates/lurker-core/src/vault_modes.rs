//! Authority policy for regular-file vaults. Never execute a fallback here.
//! A mode belongs to the cryptographic provider, independently of the filesystem.
use crate::{
    AppError, AppResult, CreateFilesystem as Fs, PrivilegeMode as Mode, SourceKind,
    VolumeType as Kind,
    actions::{Action, method_name},
};
use serde::Serialize;

pub const PROTOCOL: u32 = 2;

/// The plan carries only a credential category. Never copy a path, key or password.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Credential {
    Passphrase,
    Keyfile,
}

impl Credential {
    pub fn from_keyfile(keyfile: bool) -> Self {
        if keyfile {
            Self::Keyfile
        } else {
            Self::Passphrase
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    Ready,
    AuthorizationRequired,
    PendingDetection,
    SessionOwner,
    Unsupported,
    Unqualified,
    PolicyDenied,
    MissingPrerequisite,
    IncompatibleHelper,
}

#[derive(Clone, Debug, Serialize)]
pub struct Choice {
    pub platform: String,
    pub build_version: &'static str,
    pub operation: &'static str,
    pub source_kind: SourceKind,
    pub method: &'static str,
    pub mode: Mode,
    pub credential: Option<Credential>,
    pub cipher: Option<crate::CreateCipher>,
    pub credential_classes: &'static [Credential],
    pub create_ciphers: &'static [crate::CreateCipher],
    pub available: bool,
    pub reason_code: Reason,
    pub reason: String,
    pub backend: Option<&'static str>,
    pub filesystem_provider: Option<&'static str>,
    pub filesystem: Option<Fs>,
    pub filesystem_authorization: Vec<&'static str>,
    pub dependencies: Vec<&'static str>,
}

impl Choice {
    fn disabled(mut self, code: Reason, reason: impl Into<String>) -> Self {
        self.available = false;
        self.credential_classes = &[];
        self.create_ciphers = &[];
        self.reason_code = code;
        self.reason = reason.into();
        self
    }

    pub fn for_profile(
        mut self,
        credential: Credential,
        cipher: Option<crate::CreateCipher>,
    ) -> Self {
        self.credential = Some(credential);
        self.cipher = cipher;
        if self.available
            && (!self.credential_classes.contains(&credential)
                || match cipher {
                    Some(cipher) => !self.create_ciphers.contains(&cipher),
                    None => !self.create_ciphers.is_empty(),
                })
        {
            return self.disabled(
                Reason::Unsupported,
                "Unsupported credential or cipher for this vault operation.",
            );
        }
        self
    }

    pub fn require(self) -> AppResult<Mode> {
        if self.available {
            Ok(self.mode)
        } else {
            Err(AppError::new(self.reason))
        }
    }
}

pub fn eligible(os: &str, kind: Kind) -> bool {
    matches!(
        (os, kind),
        ("linux", Kind::Luks | Kind::Luks1 | Kind::Veracrypt)
            | ("macos" | "openbsd" | "freebsd", Kind::Veracrypt)
            | ("dragonfly", Kind::Veracrypt | Kind::Luks1)
    )
}

pub fn closing(action: Action) -> bool {
    matches!(
        action,
        Action::Close | Action::Unmount | Action::SessionClose
    )
}

// Release eligibility is independent of provider presence. Only the
// reviewed version may be admitted. Do not infer one from the other.
fn linux_user_luks_qualified(kind: Kind) -> bool {
    const QUALIFIED: &[Kind] = &[];
    QUALIFIED.contains(&kind)
}

pub(crate) fn linux_user_luks_filesystem(kind: Kind, fs: Fs) -> bool {
    matches!(kind, Kind::Luks | Kind::Luks1) && fs == Fs::Btrfs
}

fn policy(os: &str, action: Action, kind: Kind, mode: Mode, fs: Option<Fs>, root: bool) -> Choice {
    use Action::*;
    use Mode::*;
    let create = matches!(action, Create | Encrypt);
    let mount = matches!(action, Mount | Decrypt);
    let mut c = Choice {
        platform: os.to_owned(),
        build_version: env!("CARGO_PKG_VERSION"),
        operation: action.spec().name,
        source_kind: SourceKind::File,
        method: method_name(kind),
        mode,
        credential: None,
        cipher: None,
        credential_classes: if closing(action) {
            &[]
        } else {
            &[Credential::Passphrase, Credential::Keyfile]
        },
        create_ciphers: if create {
            &[
                crate::CreateCipher::Aes,
                crate::CreateCipher::Serpent,
                crate::CreateCipher::Twofish,
            ]
        } else {
            &[]
        },
        available: true,
        reason_code: Reason::Ready,
        reason: String::new(),
        backend: None,
        filesystem_provider: None,
        filesystem: None,
        filesystem_authorization: Vec::new(),
        dependencies: Vec::new(),
    };
    if !eligible(os, kind)
        || !matches!(
            action,
            Open | Create | Mount | Encrypt | Decrypt | Close | Unmount | SessionClose
        )
        || mode == Unknown
        || (os == "macos" && action == SessionClose)
    {
        return c.disabled(
            Reason::Unsupported,
            "Mode selection requires a supported LUKS or VeraCrypt regular-file vault.",
        );
    }
    if root && mode == Unprivileged {
        return c.disabled(
            Reason::PolicyDenied,
            "Unprivileged mode must run as your login user, without sudo.",
        );
    }
    let user = mode == Unprivileged;
    c.backend =
        Some(match (os, kind, mode) {
            ("macos", _, Privileged) => {
                return c.disabled(
                    Reason::Unsupported,
                    "macOS runs VeraCrypt file vaults as the login user.",
                );
            }
            ("macos", _, _) => "veracrypt-macfuse",
            ("linux", Kind::Veracrypt, Unprivileged) => "lurker-veracrypt",
            ("linux", Kind::Veracrypt, Privileged) => "cryptsetup-tcrypt",
            ("linux", _, Unprivileged) => {
                // Do not infer qualification from a development binary on PATH.
                // A stopped release gate must not strand an existing, owned session.
                if !closing(action) && !linux_user_luks_qualified(kind) {
                    return c.disabled(
                        Reason::Unqualified,
                        format!(
                            "Unprivileged {} requires a qualified Linux sector provider.",
                            method_name(kind)
                        ),
                    );
                }
                "lurker-luks"
            }
            ("linux", _, _) => "cryptsetup",
            ("freebsd", _, Unprivileged) => {
                return c.disabled(
                    Reason::Unqualified,
                    "FreeBSD has no qualified login-user VeraCrypt transport.",
                );
            }
            ("openbsd", _, Unprivileged) => return c.disabled(
                Reason::Unsupported,
                "OpenBSD requires administrator access for VeraCrypt and auxiliary FUSE mounts.",
            ),
            ("dragonfly", _, Unprivileged) => return c.disabled(
                Reason::Unsupported,
                "DragonFly BSD requires privileged attachment and mapping of the encrypted file.",
            ),
            ("dragonfly", Kind::Luks1, _) => "cryptsetup",
            ("dragonfly", _, _) => "lurker-tcplay",
            ("freebsd", _, _) => "veracrypt-md",
            ("openbsd", _, _) => "veracrypt-vnd",
            _ => unreachable!(),
        });
    if closing(action) {
        c.reason_code = Reason::SessionOwner;
        c.reason = "Must match the active file vault owner.".into();
        return c;
    }
    if os == "linux" {
        if user {
            c.dependencies.extend([c.backend.unwrap(), "fusermount3"]);
            if create && kind != Kind::Veracrypt {
                c.dependencies.push("cryptsetup");
            }
            if create || mount {
                c.dependencies.push("lurker-fs");
            }
        } else {
            c.dependencies.extend(["cryptsetup", "losetup"]);
            if create && kind == Kind::Veracrypt {
                c.dependencies.push("lurker-veracrypt-create");
            }
            if mount {
                c.dependencies.extend(["mount", "umount"]);
            }
        }
    }
    if create {
        let supported = Fs::for_vault(os, kind, SourceKind::File);
        c.filesystem = fs.or_else(|| supported.first().copied());
        if !c.filesystem.is_some_and(|f| supported.contains(&f)) {
            return c.disabled(
                Reason::Unsupported,
                "Unsupported filesystem for this vault.",
            );
        }
        if os == "linux" && user && kind != Kind::Veracrypt
            && !c.filesystem.is_some_and(|fs| linux_user_luks_filesystem(kind, fs))
        {
            return c.disabled(
                Reason::Unqualified,
                "This filesystem is unavailable for login-user LUKS vaults.",
            );
        }
        if os == "linux" && user && c.filesystem == Some(Fs::Zfs) {
            return c.disabled(
                Reason::Unqualified,
                "No qualified filesystem-only ZFS authorization for this login-user vault.",
            );
        }
    }
    if create || mount {
        c.filesystem_provider = Some(match (os, user) {
            ("linux", true) => "lurker-fs",
            ("macos", _) => "macos",
            _ => "native",
        });
    }
    if !user {
        c.reason_code = Reason::AuthorizationRequired;
        c.reason = "Uses administrator authority.".into();
        if create {
            c.filesystem_authorization.push("format");
        }
        if mount {
            c.filesystem_authorization
                .extend(["mount", "flush", "unmount"]);
        }
    } else if os == "macos" && create && c.filesystem == Some(Fs::Zfs) {
        c.reason_code = Reason::AuthorizationRequired;
        c.reason = "Only ZFS filesystem operations may request administrator approval.".into();
        c.filesystem_authorization.extend(["format", "mount", "unmount", "export"]);
    } else if mount {
        c.reason_code = Reason::PendingDetection;
        c.reason = if os == "macos" {
            "Filesystem detected after unlock. ZFS may request administrator approval.".into()
        } else {
            "Filesystem detected after unlock. Only supported user mounts can proceed.".into()
        };
    }
    c
}

pub(crate) fn admit(action: Action, kind: Kind, mode: Mode, fs: Option<Fs>) -> AppResult<Mode> {
    policy(
        std::env::consts::OS,
        action,
        kind,
        mode,
        fs,
        crate::effective_uid() == 0,
    )
    .require()
}

/// Only probe the selected path. Never prompt, create state or enumerate devices.
pub fn choice(action: Action, kind: Kind, mode: Mode, fs: Option<Fs>) -> Choice {
    let c = policy(
        std::env::consts::OS,
        action,
        kind,
        mode,
        fs,
        crate::effective_uid() == 0,
    );
    if !c.available || closing(action) {
        return c;
    }
    #[cfg(target_os = "linux")]
    {
        if mode == Mode::Unprivileged {
            if c.dependencies.contains(&"cryptsetup") {
                if let Err(e) = crate::trusted_system_executable("cryptsetup") {
                    return c.disabled(Reason::MissingPrerequisite, e.message);
                }
            }
            let probe = if kind == Kind::Veracrypt {
                crate::userspace::veracrypt_readiness(action != Action::Open)
            } else {
                crate::userspace::luks_readiness(kind, action != Action::Open)
            };
            if let Err(e) = probe {
                let reason = if e.message.starts_with("Incompatible") {
                    Reason::IncompatibleHelper
                } else {
                    Reason::MissingPrerequisite
                };
                return c.disabled(reason, e.message);
            }
        } else {
            for &name in &c.dependencies {
                let found = if name == "lurker-veracrypt-create" {
                    crate::system::creator_installed()
                } else {
                    crate::system::require_command(name).is_ok()
                };
                if !found {
                    return c.disabled(Reason::MissingPrerequisite, format!("Missing {name}."));
                }
            }
        }
        if let Some(fs) = c.filesystem {
            if let Some(reason) =
                crate::filesystem_choices::linux_missing(fs, mode == Mode::Unprivileged)
            {
                return c.disabled(Reason::MissingPrerequisite, reason);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Err(reason) = crate::actions::availability(method_name(kind)) {
            return c.disabled(Reason::MissingPrerequisite, reason);
        }
        if let Some(fs) = c.filesystem {
            if let Some((_, Some(reason))) = Fs::vault_choices(kind, SourceKind::File)
                .into_iter()
                .find(|(f, _)| *f == fs)
            {
                return c.disabled(Reason::MissingPrerequisite, reason);
            }
        }
    }
    c
}

/// Non-secret description of a file request. Both sides compute the same
/// plan before the desktop may transmit a command containing credentials.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preflight {
    protocol: u32,
    operation: String,
    method: Kind,
    mode: Mode,
    filesystem: Option<Fs>,
    cipher: Option<crate::CreateCipher>,
    keyfile: bool,
}

impl Preflight {
    pub fn for_command(command: &crate::CommandAction) -> Option<Self> {
        use crate::CommandAction::*;
        let method = command.volume_type();
        if !eligible(std::env::consts::OS, method) {
            return None;
        }
        let (operation, filesystem, cipher, keyfile) = match command {
            Create(c) if c.source_kind == SourceKind::File => (
                Action::Create,
                c.filesystem,
                Some(c.cipher),
                c.keyfile.is_some(),
            ),
            Mount(c) if c.source.is_file() => (
                if c.open_only {
                    Action::Open
                } else {
                    Action::Mount
                },
                None,
                None,
                c.keyfile.is_some(),
            ),
            _ => return None,
        };
        Some(Self {
            protocol: PROTOCOL,
            operation: operation.spec().name.into(),
            method,
            mode: command.privilege_mode(),
            filesystem,
            cipher,
            keyfile,
        })
    }

    pub fn response(&self) -> AppResult<serde_json::Value> {
        let operation = Action::parse(&self.operation)
            .filter(|a| matches!(a, Action::Create | Action::Open | Action::Mount))
            .ok_or_else(|| AppError::new("Invalid vault operation."))?;
        if self.protocol != PROTOCOL
            || self.cipher.is_some() != (operation == Action::Create)
            || (self.filesystem.is_some() && operation != Action::Create)
        {
            return Err(AppError::new("Invalid vault preflight."));
        }
        let choice = choice(operation, self.method, self.mode, self.filesystem)
            .for_profile(Credential::from_keyfile(self.keyfile), self.cipher);
        if !choice.available {
            return Err(AppError::new(choice.reason));
        }
        Ok(
            serde_json::json!({"request":self,"plan":choice,"detect_after_unlock":operation==Action::Mount}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_luks_writers_are_separate_from_veracrypt_and_native_filesystems() {
        for kind in [Kind::Luks, Kind::Luks1] {
            for fs in Fs::for_vault("linux", kind, SourceKind::File) {
                assert_eq!(linux_user_luks_filesystem(kind, fs), fs == Fs::Btrfs);
            }
        }
        assert!(!linux_user_luks_filesystem(Kind::Veracrypt, Fs::Btrfs));
    }

    #[test]
    fn policy_matrix_is_per_method_and_authority() {
        use Kind::*;
        for (os, kind, privileged, user) in [
            ("linux", Luks, true, false),
            ("linux", Luks1, true, false),
            ("linux", Veracrypt, true, true),
            ("macos", Veracrypt, false, true),
            ("freebsd", Veracrypt, true, false),
            ("openbsd", Veracrypt, true, false),
            ("dragonfly", Luks1, true, false),
            ("dragonfly", Veracrypt, true, false),
            ("dragonfly", Luks, false, false),
            ("netbsd", Veracrypt, false, false),
            ("macos", Luks1, false, false),
            ("linux", Cryfs, false, false),
        ] {
            for action in [
                Action::Open,
                Action::Mount,
                Action::Create,
                Action::Encrypt,
                Action::Decrypt,
            ] {
                for (mode, want) in [(Mode::Privileged, privileged), (Mode::Unprivileged, user)] {
                    let c = policy(os, action, kind, mode, None, false);
                    assert_eq!(c.available, want, "{os} {kind} {action:?} {mode:?}");
                    if !want {
                        assert!(!c.reason.is_empty());
                    }
                }
                assert!(!policy(os, action, kind, Mode::Unprivileged, None, true).available);
            }
        }
    }
    #[test]
    fn compiled_creation_profiles_match_independent_file_vault_matrix() {
        use crate::CreateCipher::{Aes, Serpent, Twofish};
        use Credential::*;
        use Fs::*;
        use Kind::{Luks, Luks1, Veracrypt};
        use Mode::{Privileged, Unprivileged};
        let linux = &[Btrfs, Ext4, Xfs, Ntfs, Exfat, Fat32, Zfs][..];
        let native = &[Ufs2, Ufs1, Ext4, Btrfs, Xfs, Ntfs, Exfat, Zfs][..];
        let mut checked = 0;
        for (os, kind, privileged, user) in [
            ("linux", Luks1, linux, &[][..]),
            ("linux", Luks, linux, &[]),
            (
                "linux",
                Veracrypt,
                linux,
                &[Btrfs, Ext4, Xfs, Ntfs, Exfat, Fat32],
            ),
            ("macos", Veracrypt, &[], &[Exfat, Apfs, Fat32, Ntfs, Zfs, Btrfs, Xfs]),
            ("freebsd", Veracrypt, native, &[]),
            ("openbsd", Veracrypt, &[Ufs2, Ufs1, Ntfs, Exfat], &[]),
            ("dragonfly", Luks1, &[Ufs1, Hammer2], &[]),
            ("dragonfly", Veracrypt, &[Ufs1, Hammer2, Fat32], &[]),
        ] {
            for (mode, expected) in [(Privileged, privileged), (Unprivileged, user)] {
                for action in [Action::Create, Action::Encrypt] {
                    for fs in [
                        Btrfs, Ext4, Xfs, Ntfs, Exfat, Fat32, Zfs, Ufs1, Ufs2, Hammer2, Apfs,
                    ] {
                        let base = policy(os, action, kind, mode, Some(fs), false);
                        for credential in [Passphrase, Keyfile] {
                            assert!(!base.clone().for_profile(credential, None).available);
                            for cipher in [Aes, Serpent, Twofish] {
                                let plan = base.clone().for_profile(credential, Some(cipher));
                                assert_eq!(plan.available, expected.contains(&fs), "{plan:?}");
                                assert_eq!(plan.cipher, Some(cipher));
                                assert_eq!(plan.credential, Some(credential));
                                if !plan.available {
                                    assert!(plan.credential_classes.is_empty());
                                    assert!(plan.create_ciphers.is_empty());
                                }
                                checked += 1;
                            }
                        }
                    }
                }
                for action in [Action::Open, Action::Mount, Action::Decrypt] {
                    let base = policy(os, action, kind, mode, None, false);
                    for credential in [Passphrase, Keyfile] {
                        assert_eq!(
                            base.clone().for_profile(credential, None).available,
                            !expected.is_empty()
                        );
                        assert!(!base.clone().for_profile(credential, Some(Aes)).available);
                    }
                }
            }
        }
        assert_eq!(checked, 2112);
    }

    #[test]
    fn macos_zfs_authorization_is_separate_from_veracrypt() {
        let plan = |action, fs| {
            policy("macos", action, Kind::Veracrypt, Mode::Unprivileged, fs, false)
        };
        let create = plan(Action::Create, Some(Fs::Zfs));
        assert!(create.available);
        assert_eq!(create.backend, Some("veracrypt-macfuse"));
        assert_eq!(create.mode, Mode::Unprivileged);
        assert_eq!(create.reason_code, Reason::AuthorizationRequired);
        assert_eq!(create.filesystem_authorization, ["format", "mount", "unmount", "export"]);
        assert_eq!(plan(Action::Mount, None).reason_code, Reason::PendingDetection);
        assert!(plan(Action::Open, None).filesystem_authorization.is_empty());
        assert!(plan(Action::Create, Some(Fs::Exfat)).filesystem_authorization.is_empty());
    }

    #[test]
    fn dependencies_belong_to_one_action() {
        let vc = |action| {
            policy(
                "linux",
                action,
                Kind::Veracrypt,
                Mode::Unprivileged,
                None,
                false,
            )
        };
        assert!(!vc(Action::Open).dependencies.contains(&"lurker-fs"));
        assert!(vc(Action::Mount).dependencies.contains(&"lurker-fs"));
        assert!(vc(Action::Close).dependencies.is_empty());
        assert!(!vc(Action::Resize).available);
        assert_eq!(vc(Action::Mount).reason_code, Reason::PendingDetection);
        assert!(
            !policy(
                "linux",
                Action::Create,
                Kind::Veracrypt,
                Mode::Unprivileged,
                Some(Fs::Zfs),
                false
            )
            .available
        );
    }
}

#[cfg(test)]
mod openbsd_tests;

#[cfg(test)]
mod dragonfly_tests;
