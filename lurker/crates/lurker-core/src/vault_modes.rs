//! Authority policy for regular-file vaults. Never execute a fallback here.
//! A mode belongs to the cryptographic provider, independently of the filesystem.
use crate::{
    actions::{method_name, Action},
    AppError, AppResult, CreateFilesystem as Fs, PrivilegeMode as Mode, SourceKind,
    VolumeType as Kind,
};
use serde::Serialize;

pub const PROTOCOL: u32 = 1;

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
    pub mode: Mode,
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
        self.reason_code = code;
        self.reason = reason.into();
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

fn policy(os: &str, action: Action, kind: Kind, mode: Mode, fs: Option<Fs>, root: bool) -> Choice {
    use Action::*;
    use Mode::*;
    let create = matches!(action, Create | Encrypt);
    let mount = matches!(action, Mount | Decrypt);
    let mut c = Choice {
        mode,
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
                )
            }
            ("macos", _, _) => "veracrypt-macfuse",
            ("linux", Kind::Veracrypt, Unprivileged) => "lurker-veracrypt",
            ("linux", Kind::Veracrypt, Privileged) => "cryptsetup-tcrypt",
            ("linux", _, Unprivileged) => {
                // Do not infer qualification from a development binary on PATH.
                // A stopped release gate must not strand an existing, owned session.
                if !closing(action) {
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
                )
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
        if user && c.filesystem == Some(Fs::Zfs) {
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
    } else if mount {
        c.reason_code = Reason::PendingDetection;
        c.reason =
            "Filesystem detected after unlock. Only supported user mounts can proceed.".into();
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
        let choice = choice(operation, self.method, self.mode, self.filesystem);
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
