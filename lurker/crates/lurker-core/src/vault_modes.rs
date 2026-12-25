//! Authority policy for regular-file vaults. Never execute a fallback here.
//! A mode belongs to the cryptographic provider, independently of the filesystem.
use crate::{
    AppError, AppResult, CreateFilesystem as Fs, PrivilegeMode as Mode, SourceKind,
    VolumeType as Kind,
    actions::method_name,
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
    pub operation: Operation,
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

    fn for_caller(self, root: bool) -> Self {
        if root && self.mode == Mode::Unprivileged {
            return self.disabled(
                Reason::PolicyDenied,
                "Unprivileged mode must run as your login user, without sudo.",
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

/// Platform support is independent of installed tools. A missing helper
/// never turns a two-mode platform into a single-mode one.
pub fn file_modes(os: &str, kind: Kind) -> &'static [Mode] {
    use Mode::*;
    match (os, kind) {
        ("linux", Kind::Luks | Kind::Luks1 | Kind::Veracrypt) => &[Privileged, Unprivileged],
        ("macos", Kind::Veracrypt) => &[Unprivileged],
        ("openbsd" | "freebsd", Kind::Veracrypt)
        | ("dragonfly", Kind::Veracrypt | Kind::Luks1) => &[Privileged],
        _ => &[],
    }
}

pub fn eligible(os: &str, kind: Kind) -> bool {
    !file_modes(os, kind).is_empty()
}

pub fn preferred_file_mode(kind: Kind, login_ready: impl FnOnce() -> bool) -> Mode {
    match file_modes(std::env::consts::OS, kind) {
        [only] => *only,
        [_, _] if kind == Kind::Veracrypt && login_ready() => Mode::Unprivileged,
        _ => Mode::Privileged,
    }
}

// Keep the helper's raw unlock and filesystem preflights distinct.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Create,
    #[serde(rename = "open")]
    Unlock,
    Mount,
    Close,
}

fn policy(os: &str, action: Operation, kind: Kind, mode: Mode, fs: Option<Fs>) -> Choice {
    use Operation::*;
    use Mode::*;
    let create = action == Create;
    let mount = action == Mount;
    let mut c = Choice {
        platform: os.to_owned(),
        build_version: env!("CARGO_PKG_VERSION"),
        operation: action,
        source_kind: SourceKind::File,
        method: method_name(kind),
        mode,
        credential: None,
        cipher: None,
        credential_classes: if action == Operation::Close {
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
        || mode == Unknown
    {
        return c.disabled(
            Reason::Unsupported,
            "Mode selection requires a supported LUKS or VeraCrypt regular-file vault.",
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
            ("linux", _, Unprivileged) => "lurker-luks",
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
            ("dragonfly", _, _) => "tcplay",
            ("freebsd", _, _) => "veracrypt-md",
            ("openbsd", _, _) => "veracrypt-vnd",
            _ => unreachable!(),
        });
    if action == Operation::Close {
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
            if mount || create {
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
            c.filesystem_authorization
                .extend(["format", "mount", "flush", "unmount"]);
        }
        if mount {
            c.filesystem_authorization
                .extend(["mount", "flush", "unmount"]);
        }
    } else if os == "macos" && create && c.filesystem == Some(Fs::Zfs) {
        c.reason_code = Reason::AuthorizationRequired;
        c.reason = "Only ZFS filesystem operations may request administrator approval.".into();
        c.filesystem_authorization
            .extend(["format", "mount", "unmount", "export"]);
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

pub(crate) fn admit(action: Operation, kind: Kind, mode: Mode, fs: Option<Fs>) -> AppResult<Mode> {
    policy(std::env::consts::OS, action, kind, mode, fs)
        .for_caller(crate::effective_uid() == 0)
        .require()
}

/// Only probe the selected path. Never prompt, create state or enumerate devices.
pub fn choice(action: Operation, kind: Kind, mode: Mode, fs: Option<Fs>) -> Choice {
    choice_with_tag(action, kind, mode, fs, false)
}

/// Form compatibility only. The backend checks the caller and tools on dispatch.
pub fn selection(
    action: Operation,
    kind: Kind,
    mode: Mode,
    fs: Option<Fs>,
    tagged: bool,
) -> Choice {
    let c = policy(std::env::consts::OS, action, kind, mode, fs);
    if !c.available || action == Operation::Close {
        return c;
    }
    if tagged
        && !(cfg!(target_os = "linux")
            && mode == Mode::Privileged
            && matches!(kind, Kind::Luks | Kind::Luks1))
    {
        return c.disabled(
            Reason::Unsupported,
            "--tag requires a native Linux LUKS mapping.",
        );
    }
    c
}

pub fn choice_with_tag(
    action: Operation,
    kind: Kind,
    mode: Mode,
    fs: Option<Fs>,
    tagged: bool,
) -> Choice {
    let c = selection(action, kind, mode, fs, tagged).for_caller(crate::effective_uid() == 0);
    if !c.available || action == Operation::Close {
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
            let probe = crate::userspace::readiness(kind, action != Operation::Unlock);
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
                    crate::trusted_system_executable(name).is_ok()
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
    operation: Operation,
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
                Operation::Create,
                c.filesystem,
                Some(c.cipher),
                c.keyfile.is_some(),
            ),
            Mount(c) if c.source.is_file() => (
                if c.open_only {
                    Operation::Unlock
                } else {
                    Operation::Mount
                },
                None,
                None,
                c.keyfile.is_some(),
            ),
            _ => return None,
        };
        Some(Self {
            protocol: PROTOCOL,
            operation,
            method,
            mode: command.privilege_mode(),
            filesystem,
            cipher,
            keyfile,
        })
    }

    pub fn response(&self) -> AppResult<serde_json::Value> {
        let operation = self.operation;
        if operation == Operation::Close
            || self.protocol != PROTOCOL
            || self.cipher.is_some() != (operation == Operation::Create)
            || (self.filesystem.is_some() && operation != Operation::Create)
        {
            return Err(AppError::new("Invalid vault preflight."));
        }
        let choice = choice(operation, self.method, self.mode, self.filesystem)
            .for_profile(Credential::from_keyfile(self.keyfile), self.cipher);
        if !choice.available {
            return Err(AppError::new(choice.reason));
        }
        Ok(
            serde_json::json!({"request":self,"plan":choice,"detect_after_unlock":operation==Operation::Mount}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn linux_luks_uses_system_cryptsetup_for_privileged_access_and_all_creation() {
        for kind in [Kind::Luks1, Kind::Luks] {
            for action in [Operation::Create, Operation::Unlock, Operation::Mount, Operation::Close] {
                let native = policy("linux", action, kind, Mode::Privileged, None);
                assert_eq!(native.backend, Some("cryptsetup"));
                assert!(!native.dependencies.contains(&"lurker-luks"));
                if action != Operation::Close {
                    assert!(native.dependencies.contains(&"cryptsetup"));
                }
            }
            let user = policy("linux", Operation::Create, kind, Mode::Unprivileged, None);
            assert!(user.dependencies.contains(&"cryptsetup"));
        }
    }

    #[test]
    fn policy_matrix_is_per_method_and_authority() {
        use Kind::*;
        for (os, kind, privileged, user) in [
            ("linux", Luks, true, true),
            ("linux", Luks1, true, true),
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
                Operation::Unlock,
                Operation::Mount,
                Operation::Create,
            ] {
                for (mode, want) in [(Mode::Privileged, privileged), (Mode::Unprivileged, user)] {
                    assert_eq!(file_modes(os, kind).contains(&mode), want, "{os} {kind}");
                    let c = policy(os, action, kind, mode, None);
                    assert_eq!(c.available, want, "{os} {kind} {action:?} {mode:?}");
                    if os == "dragonfly" && kind == Veracrypt && want {
                        assert_eq!(c.backend, Some("tcplay"));
                    }
                    if !want {
                        assert!(!c.reason.is_empty());
                    }
                }
                assert!(!policy(os, action, kind, Mode::Unprivileged, None).for_caller(true).available);
            }
        }
    }
    #[test]
    fn macos_zfs_authorization_is_separate_from_veracrypt() {
        let plan = |action, fs| {
            policy(
                "macos",
                action,
                Kind::Veracrypt,
                Mode::Unprivileged,
                fs,
            )
        };
        let create = plan(Operation::Create, Some(Fs::Zfs));
        assert!(create.available);
        assert_eq!(create.backend, Some("veracrypt-macfuse"));
        assert_eq!(create.mode, Mode::Unprivileged);
        assert_eq!(create.reason_code, Reason::AuthorizationRequired);
        assert_eq!(
            create.filesystem_authorization,
            ["format", "mount", "unmount", "export"]
        );
        assert_eq!(
            plan(Operation::Mount, None).reason_code,
            Reason::PendingDetection
        );
        assert!(plan(Operation::Unlock, None).filesystem_authorization.is_empty());
        assert!(
            plan(Operation::Create, Some(Fs::Exfat))
                .filesystem_authorization
                .is_empty()
        );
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
            )
        };
        assert!(!vc(Operation::Unlock).dependencies.contains(&"lurker-fs"));
        assert!(vc(Operation::Mount).dependencies.contains(&"lurker-fs"));
        assert!(vc(Operation::Close).dependencies.is_empty());
        assert_eq!(vc(Operation::Mount).reason_code, Reason::PendingDetection);
        assert!(
            !policy(
                "linux",
                Operation::Create,
                Kind::Veracrypt,
                Mode::Unprivileged,
                Some(Fs::Zfs),
            )
            .available
        );
    }
}
