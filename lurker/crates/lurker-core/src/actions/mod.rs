//! The UI and CLI share the same command contract. Paths stay native OS
//! strings and secrets are supplied separately, never as command arguments.
mod apple;
#[cfg(any(target_os = "netbsd", test))]
pub(crate) mod cgd;
#[cfg(any(target_os = "freebsd", test))]
mod freebsd;
mod veracrypt;
mod workflows;
pub use workflows::availability;
#[cfg(target_os = "linux")]
mod luks;
mod metadata;
mod native;
mod passphrase;
mod route;
pub use route::{file_method_hint, matches_session, Route};
pub(crate) mod common;
pub use common::Secrets;
mod catalog;
use crate::{AppError, AppResult, ColorMode, CreateCipher, CreateFilesystem, VolumeType};
pub use catalog::{Action, Spec, ACTIONS};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

pub const FLAGS: &[&str] = &[
    "passphrase",
    "no-mount",
    "force",
    "json",
    "add",
    "upgrade-kdf",
    "uppercase",
    "lowercase",
    "numbers",
    "special-characters",
    "space",
];

pub fn volume_type(s: &str) -> Option<VolumeType> {
    match s {
        "luks2" => Some(VolumeType::Luks),
        "auto" | "luks" => None,
        _ => VolumeType::parse(s),
    }
}

pub fn method_name(v: VolumeType) -> &'static str {
    if v == VolumeType::Luks {
        "luks2"
    } else {
        v.as_str()
    }
}

pub fn on_platform(m: &str, os: &str) -> bool {
    matches!(m, "age" | "gnupg" | "openssl")
        || volume_type(m)
            .is_some_and(|v| v.supports_platform(os) && !(os == "dragonfly" && v.is_directory()))
}

/// Convert exact binary units to the core's decimal GiB representation.
pub fn size_gib(value: &str) -> AppResult<String> {
    let error = || AppError::new("Use a positive size such as 512MiB or 4GiB.");
    let (number, factor) = [("MiB", 1u64), ("GiB", 1024), ("TiB", 1048576)]
        .into_iter()
        .find_map(|(unit, factor)| value.strip_suffix(unit).map(|v| (v, factor)))
        .ok_or_else(error)?;
    let (whole, frac) = number.split_once('.').unwrap_or((number, "0"));
    if whole.is_empty()
        || frac.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return Err(error());
    }
    let denominator = 10u128
        .checked_pow(if number.contains('.') {
            frac.len() as u32
        } else {
            0
        })
        .ok_or_else(error)?;
    let raw = number
        .replace('.', "")
        .parse::<u128>()
        .map_err(|_| error())?
        .checked_mul(factor as u128)
        .ok_or_else(error)?;
    if raw % denominator != 0 {
        return Err(AppError::new("Size must be a whole number of MiB."));
    }
    let mib = u64::try_from(raw / denominator).map_err(|_| error())?;
    if mib == 0 || mib > u64::MAX / (1024 * 1024) {
        return Err(error());
    }
    Ok(if mib % 1024 == 0 {
        (mib / 1024).to_string()
    } else {
        format!("{}.{:010}", mib / 1024, (mib % 1024) * 9765625)
            .trim_end_matches('0')
            .to_string()
    })
}

/// Restricted helper message. Both sides reparse the action and require
/// the native maintenance route. Credentials only travel on private stdin.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Maintenance {
    pub maintenance: Vec<String>,
    pub secrets: Secrets,
}

impl Maintenance {
    pub fn validate(&self) -> AppResult<(Request, VolumeType)> {
        let args = self
            .maintenance
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>();
        let req = Request::parse(&args)?;
        if let Route::Native(kind) = req.route(&self.secrets)? {
            if req.native_authorization(kind)
                && req.paths.iter().all(|p| p.is_absolute())
                && ["key-file", "new-key-file", "input", "output", "backup"]
                    .iter()
                    .all(|k| req.path(k).is_none_or(Path::is_absolute))
            {
                return Ok((req, kind));
            }
        }
        Err(AppError::new(
            "Only native administrator operations with absolute paths are accepted.",
        ))
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub action: Action,
    pub paths: Vec<PathBuf>,
    options: BTreeMap<String, Vec<OsString>>,
    pub color: ColorMode,
}

impl Request {
    pub fn parse(args: &[OsString]) -> AppResult<Self> {
        let mut args = args.iter();
        let mut positional = false;
        let mut action = None;
        let mut paths = vec![];
        let mut options = BTreeMap::<String, Vec<OsString>>::new();
        let mut color = None;
        while let Some(arg) = args.next() {
            if !positional && arg == "--" {
                positional = true;
                continue;
            }
            if positional || !arg.as_bytes().starts_with(b"-") {
                if action.is_none() {
                    action = Some(arg.to_str().and_then(Action::parse).ok_or_else(|| {
                        AppError::new(format!("Unknown action {arg:?}. Run lurker help."))
                    })?);
                } else if arg.is_empty() {
                    return Err(AppError::new("Empty operand."));
                } else {
                    paths.push(PathBuf::from(arg))
                }
                continue;
            }
            let mut split = arg.as_bytes().splitn(2, |&b| b == b'=');
            let name = std::str::from_utf8(split.next().unwrap())
                .ok()
                .and_then(|s| s.strip_prefix("--"))
                .ok_or_else(|| AppError::new(format!("Invalid option {arg:?}.")))?;
            let inline = split.next().map(OsStr::from_bytes);
            if name == "readonly" {
                return Err(AppError::new("Option --readonly was removed. Mount access follows filesystem and driver capabilities."));
            }
            if name != "color" && !action.is_some_and(|a| a.spec().accepts(name)) {
                return Err(AppError::new(format!(
                    "Invalid option --{name}. Run lurker help."
                )));
            }
            let val = if FLAGS.contains(&name) {
                if inline.is_some() {
                    return Err(AppError::new(format!("--{name} takes no value.")));
                }
                OsString::new()
            } else {
                inline
                    .or_else(|| {
                        args.next()
                            .map(OsString::as_os_str)
                            .filter(|v| !v.as_bytes().starts_with(b"--"))
                    })
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| AppError::new(format!("--{name} needs a value.")))?
                    .to_owned()
            };
            if name == "color" {
                if color.is_some() {
                    return Err(AppError::new("Duplicate --color."));
                }
                color = Some(
                    val.to_str()
                        .and_then(ColorMode::parse)
                        .ok_or_else(|| AppError::new("Choose --color auto, always or never."))?,
                );
                continue;
            }
            if name != "recipient" && options.contains_key(name) {
                return Err(AppError::new(format!("Duplicate --{name}.")));
            }
            options.entry(name.into()).or_default().push(val);
        }
        let action = action.ok_or_else(|| AppError::new("Choose an action. Run lurker help."))?;
        let req = Self {
            action,
            paths,
            options,
            color: color.unwrap_or(ColorMode::Auto),
        };
        req.validate()?;
        Ok(req)
    }
    pub fn has(&self, k: &str) -> bool {
        self.options.contains_key(k)
    }
    pub fn values(&self, k: &str) -> &[OsString] {
        self.options.get(k).map(Vec::as_slice).unwrap_or_default()
    }
    pub fn value(&self, k: &str) -> Option<&OsStr> {
        self.values(k).first().map(OsString::as_os_str)
    }
    pub fn path(&self, k: &str) -> Option<&Path> {
        self.value(k).map(Path::new)
    }
    pub fn text(&self, k: &str) -> Option<&str> {
        self.value(k).and_then(OsStr::to_str)
    }
    pub fn requested_mode(&self) -> Option<crate::PrivilegeMode> {
        self.text("mode").and_then(crate::PrivilegeMode::parse)
    }
    pub fn method(&self) -> Option<&str> {
        self.text("method")
    }
    pub fn required(&self, k: &str) -> AppResult<&OsStr> {
        self.value(k)
            .ok_or_else(|| AppError::new(format!("{} requires --{k}.", self.action.spec().name)))
    }
    pub fn only(&self, keys: &str) -> AppResult<()> {
        if let Some(k) = self
            .options
            .keys()
            .find(|k| !keys.split_whitespace().any(|v| v == *k))
        {
            return Err(AppError::new(format!(
                "--{k} does not apply to this operation."
            )));
        }
        Ok(())
    }
    fn validate(&self) -> AppResult<()> {
        use Action::*;
        let spec = self.action.spec();
        let n = self.paths.len();
        let invalid = || {
            AppError::new(format!(
                "Invalid arguments for {}. Run lurker {} --help.",
                spec.name, spec.name
            ))
        };
        if !(spec.min..=spec.max).contains(&n) {
            return Err(invalid());
        }
        for k in [
            "method",
            "cipher",
            "filesystem",
            "size",
            "tag",
            "user-id",
            "key-slot",
            "new-key-slot",
            "timeout",
        ] {
            if self.has(k) && self.text(k).is_none() {
                return Err(invalid());
            }
        }
        if self.has("mode") {
            self.requested_mode()
                .ok_or_else(|| AppError::new("Choose --mode privileged or --mode unprivileged."))?;
            if self
                .method()
                .is_some_and(|m| !matches!(m, "luks1" | "luks2" | "veracrypt"))
            {
                return Err(AppError::new(
                    "--mode applies only to LUKS and VeraCrypt file vaults.",
                ));
            }
        }
        if let Some(m) = self.method() {
            if !spec.supports(m) {
                return Err(AppError::new(format!(
                    "Unsupported method {m:?} for {}.",
                    spec.name
                )));
            }
        }
        if let Some(s) = self.text("size") {
            size_gib(s)?;
        }
        if let Some(s) = self.text("cipher") {
            CreateCipher::parse(s).ok_or_else(invalid)?;
        }
        if let Some(s) = self.text("filesystem") {
            CreateFilesystem::parse(s).ok_or_else(invalid)?;
        }
        for k in ["key-slot", "new-key-slot"] {
            if self
                .text(k)
                .is_some_and(|v| !matches!(v.parse::<u8>(), Ok(0..=31)))
            {
                return Err(AppError::new("Slot must be in 0–31."));
            }
        }
        if self.has("passphrase") && self.has("passphrase-file") {
            return Err(invalid());
        }
        if self.has("tag")
            && (!cfg!(target_os = "linux")
                || self
                    .method()
                    .is_some_and(|m| !matches!(m, "luks1" | "luks2")))
        {
            return Err(AppError::new("--tag requires Linux LUKS."));
        }
        match self.action {
            Open if self.has("no-mount") => {
                if n != 1 || self.method().and_then(volume_type).is_some_and(VolumeType::is_directory) {
                    return Err(AppError::new("--no-mount requires a vault source without a mountpoint."));
                }
            }
            Open if n != 2 => return Err(invalid()),
            Close if self.has("force") && self.method().and_then(volume_type).is_some_and(VolumeType::is_directory) => {
                return Err(AppError::new("--force is unavailable for encrypted directories."));
            }
            GeneratePassphrase => {
                self.passphrase_options()?;
            }
            Encrypt | GenerateKeyPair | RecipientExport | RecipientSet | SignatureCreate
            | SignatureVerify => {
                self.required("method")?;
            }
            RemoveKey => {
                self.required("key-slot")?;
            }
            MetadataBackup => {
                self.required("output")?;
            }
            MetadataRestore => {
                self.required("input")?;
            }
            Check if n == 0 && !self.has("recipient") && !self.has("private-key") => {
                return Err(invalid())
            }
            _ => (),
        }
        if self.has("add") && self.method() != Some("gnupg") {
            return Err(AppError::new("--add is GnuPG-only."));
        }
        if self.has("passphrase-file") && self.method().is_some_and(|m| m != "gnupg") {
            return Err(AppError::new("--passphrase-file is GnuPG-only."));
        }
        if self.action == Session {
            match self.paths.as_slice() {
                [] => (),
                [v] if v == Path::new("list") => (),
                [v, _] if v == Path::new("status") => (),
                _ => return Err(invalid()),
            }
        }
        if self.has("timeout") {
            self.only("method mode timeout")?;
            self.required("method")?;
            if cfg!(target_os = "macos")
                || !self.paths[0].is_absolute()
                || !matches!(
                    self.text("timeout").and_then(|s| s.parse::<u64>().ok()),
                    Some(1..)
                )
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn parse(args: &str) -> AppResult<Request> {
        Request::parse(&args.split_whitespace().map(Into::into).collect::<Vec<_>>())
    }
    #[test]
    fn softraid_takes_one_source() {
        for command in [
            "create --method softraid --size 1GiB vault",
            "open --method softraid vault mountpoint",
            "open --method softraid --no-mount /dev/sd2c",
        ] {
            assert!(parse(command).is_ok(), "{command}");
            assert!(parse(&format!("{command} /dev/sd3c")).is_err());
        }
    }

    #[test]
    fn apple_is_one_method_and_apfs_is_a_filesystem() {
        assert!(parse("create --method apple --size 1GiB --filesystem apfs vault").is_ok());
        assert!(parse("create --method apfs --size 1GiB vault").is_err());
        assert!(parse("open --method apfs vault").is_err());
    }

    #[test]
    fn exact_vocabulary() {
        assert_eq!(ACTIONS.len(), 25);
        for s in ACTIONS {
            assert_eq!(Action::parse(s.name), Some(s.action));
            assert_eq!(s.action.spec().name, s.name);
            for m in s.methods.split_whitespace() {
                assert!(
                    volume_type(m).is_some() || matches!(m, "age" | "gnupg" | "openssl"),
                    "{m}"
                );
            }
        }
        for old in [
            "recipientList",
            "suspend",
            "resume",
            "keys",
            "keyslots",
            "add-key",
            "remove-key",
            "createvc",
            "reencrypt",
            "protectKey",
            "upgrade",
            "addRecipient",
            "migrate",
            "generate-keyfile",
            "convertEncryption",
        ] {
            assert!(Action::parse(old).is_none())
        }
    }
    #[test]
    fn mode_is_an_explicit_two_value_option() {
        for args in [
            "create --mode=privileged vault",
            "mount --mode privileged input dir",
            "unmount --mode=privileged dir",
            "close --method luks2 --mode privileged /vault",
        ] {
            assert_eq!(
                parse(args).unwrap().requested_mode(),
                Some(crate::PrivilegeMode::Privileged)
            );
        }
        assert_eq!(parse("open vault view").unwrap().requested_mode(), None);
        for args in [
            "open --mode auto vault",
            "open --mode unknown vault",
            "open vault --mode",
            "open --mode privileged --mode=privileged vault",
            "open --unprivileged vault",
            "encrypt --method age --mode privileged a b",
            "mount --method cryfs --mode privileged a b",
            "metadataDump --mode privileged vault",
            "addKey --mode privileged vault",
        ] {
            assert!(parse(args).is_err(), "{args}");
        }
    }
    #[test]
    fn lifecycle_aliases_share_arguments_and_validation() {
        for name in ["open", "mount"] {
            for args in ["vault view", "--no-mount vault", "--method cryfs dir view"] {
                assert_eq!(parse(&format!("{name} {args}")).unwrap().action, Action::Open);
            }
            for args in ["vault", "--no-mount vault view", "--no-mount --method cryfs dir"] {
                assert!(parse(&format!("{name} {args}")).is_err());
            }
        }
        for name in ["close", "unmount"] {
            for args in ["target", "--force vault", "--method cryfs dir"] {
                assert_eq!(parse(&format!("{name} {args}")).unwrap().action, Action::Close);
            }
            assert!(parse(&format!("{name} --force --method cryfs dir")).is_err());
        }
    }
    #[test]
    fn options_and_aliases() {
        let r = parse("encrypt --method=age --recipient A --recipient=B -- -in out").unwrap();
        assert_eq!(r.values("recipient").len(), 2);
        assert_eq!(r.paths[0], Path::new("-in"));
        for args in [
            "create vault 1",
            "open",
            "close --size 1GiB target",
            "mount vault",
            "create --type luks dest",
            "removeKey vault",
            "methodList --json=1",
            "recipientSet --method age --add a b",
            "session shutdown --method luks2 relative",
            "create --force --force dest",
            "mount --tag x --method veracrypt f d",
        ] {
            assert!(parse(args).is_err(), "{args}")
        }
    }
    #[test]
    fn session_operands_and_options_are_scoped_to_one_operation() {
        for args in [
            "session",
            "session list --json",
            "session status --json /vault",
        ] {
            assert!(parse(args).is_ok(), "{args}");
        }
        for args in [
            "sessionList",
            "sessionClose /vault",
            "sessionStatus /view",
            "session list /vault",
            "session status",
            "session mount /vault",
            "session unmount",
            "session mount /vault /view",
            "session unmount /view",
            "session close /vault",
            "session close --json /vault",
            "session close --timeout 5 /vault",
            "session close",
            "session shutdown /vault",
            "session shutdown --method age /vault",
            "session shutdown --method luks2 --timeout 0 /vault",
            "session unknown",
        ] {
            assert!(parse(args).is_err(), "{args}");
        }
    }

    #[test]
    fn sizes() {
        for (v, n) in [
            ("1MiB", 1),
            ("512MiB", 512),
            ("4GiB", 4096),
            ("1.5TiB", 1572864),
        ] {
            assert_eq!(
                crate::size::size_gb_to_mib(&size_gib(v).unwrap()).unwrap(),
                n
            )
        }
        for s in [
            "1",
            "0GiB",
            "1.1MiB",
            "-2MiB",
            "99999999999999999999999TiB",
            "1..2GiB",
        ] {
            assert!(size_gib(s).is_err())
        }
    }
}
