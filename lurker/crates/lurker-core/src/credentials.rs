use crate::{AppError, AppResult, CommandAction, VolumeType};
#[cfg(target_os = "linux")]
use zeroize::Zeroizing;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
#[cfg(not(target_os = "linux"))]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn random_unlock_secret() -> AppResult<[u8; 32]> {
    let mut secret = [0; 32];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut secret))
        .map_err(|error| AppError::io("Could not read system randomness", error))?;
    Ok(secret)
}

pub fn generate_passphrase() -> AppResult<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
    Ok(URL_SAFE_NO_PAD.encode(random_unlock_secret()?))
}

pub fn generate_keyfile(path: &Path) -> AppResult<()> {
    // Refuse an occupied name before generating or staging any secret.
    // persist_noclobber remains necessary if another process wins the race.
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(AppError::new("Key file destination already exists.")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(AppError::io("Inspect key file destination", error)),
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = tempfile::Builder::new()
        .prefix(".lurker-key-")
        .tempfile_in(parent)
        .map_err(|error| AppError::io("Could not stage keyfile", error))?;
    staged
        .write_all(&random_unlock_secret()?)
        .and_then(|()| staged.as_file().sync_all())
        .map_err(|error| AppError::io("Could not write keyfile", error))?;
    staged
        .persist_noclobber(path)
        .map_err(|error| AppError::io("Could not publish keyfile", error.error))?;
    Ok(())
}

// Configure the terminal before showing the prompt. rpassword's convenience
// prompt prints first, which can echo a fast paste before its raw mode starts.
struct PasswordTerminal {
    file: File,
    original: libc::termios,
}

impl Read for PasswordTerminal {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        let count = self.file.read(bytes)?;
        if bytes[..count].contains(&3) {
            // Return through the terminal guard instead of raising SIGINT while
            // echo is disabled. rpassword still handles UTF-8 and line editing.
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "Passphrase entry cancelled",
            ));
        }
        Ok(count)
    }
}

impl Drop for PasswordTerminal {
    fn drop(&mut self) {
        // SAFETY: the descriptor and saved terminal attributes are still live.
        unsafe {
            libc::tcsetattr(self.file.as_raw_fd(), libc::TCSANOW, &self.original);
        }
    }
}

pub(crate) fn prompt_passphrase(prompt: &str) -> std::io::Result<String> {
    let file = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    let mut original = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr initializes the supplied termios on success.
    if unsafe { libc::tcgetattr(file.as_raw_fd(), original.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let original = unsafe { original.assume_init() };
    let mut input = PasswordTerminal { file, original };
    let mut hidden = original;
    hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ICANON | libc::ISIG);
    hidden.c_cc[libc::VMIN] = 1;
    hidden.c_cc[libc::VTIME] = 0;
    // SAFETY: this descriptor is our controlling terminal, with valid attributes.
    if unsafe { libc::tcsetattr(input.file.as_raw_fd(), libc::TCSANOW, &hidden) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut output = input.file.try_clone()?;
    input.file.write_all(prompt.as_bytes())?;
    input.file.flush()?;
    let config = rpassword::ConfigBuilder::new()
        .input_reader(input)
        .output_discard()
        .build();
    let result = rpassword::read_password_with_config(config);
    let _ = output.write_all(b"\n");
    result
}

#[cfg(target_os = "linux")]
pub(crate) fn pin_keyfile(path: &Path) -> AppResult<File> {
    use rustix::fs::{CWD, Mode, OFlags, ResolveFlags, openat2};
    // O_PATH resolves an ordinary alias without opening a substituted device,
    // pipe or socket for I/O. Reopen only the verified regular file.
    let pin = File::from(
        openat2(
            CWD,
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        )
        .map_err(|e| AppError::io("Pin keyfile", e.into()))?,
    );
    let meta = pin
        .metadata()
        .map_err(|e| AppError::io("Inspect keyfile", e))?;
    if !meta.is_file() || meta.len() == 0 {
        return Err(AppError::new("Keyfile must be a non-empty regular file."));
    }
    File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(|e| AppError::io("Read pinned keyfile", e))
}

// VeraCrypt mixes a separate binary keyfile into the password. Keep the
// verified descriptor open in the parent while the child reads this path.
#[cfg(target_os = "linux")]
pub(crate) fn veracrypt_keyfile_arg(file: Option<&File>) -> std::ffi::OsString {
    file.map(|f| format!("/proc/{}/fd/{}", std::process::id(), f.as_raw_fd()).into())
        .unwrap_or_default()
}

#[cfg(target_os = "linux")]
pub(crate) fn luks_credential(password: &str, keyfile: Option<&Path>) -> AppResult<Zeroizing<Vec<u8>>> {
    const MAX_CREDENTIAL: usize = 8 * 1024 * 1024;
    let Some(path) = keyfile else {
        if password.is_empty() || password.len() > MAX_CREDENTIAL {
            return Err(AppError::new("Invalid LUKS credential length."));
        }
        return Ok(Zeroizing::new(password.as_bytes().to_vec()));
    };
    let mut file = pin_keyfile(path)?;
    let meta = file.metadata().map_err(|e| AppError::io("Inspect LUKS credential", e))?;
    if !password.is_empty() || !(1..=MAX_CREDENTIAL as u64).contains(&meta.len()) {
        return Err(AppError::new(
            "Expected one nonempty LUKS keyfile of at most 8 MiB.",
        ));
    }
    let unchanged = |current: &fs::Metadata| {
        current.is_file()
            && current.dev() == meta.dev()
            && current.ino() == meta.ino()
            && current.len() == meta.len()
            && current.ctime() == meta.ctime()
            && current.ctime_nsec() == meta.ctime_nsec()
            && current.mtime() == meta.mtime()
            && current.mtime_nsec() == meta.mtime_nsec()
    };
    if !file.metadata().as_ref().is_ok_and(unchanged) {
        return Err(AppError::new("LUKS keyfile changed before reading."));
    }
    let mut bytes = Zeroizing::new(vec![0; meta.len() as usize]);
    file.read_exact(&mut bytes)
        .map_err(|e| AppError::io("Read binary LUKS credential", e))?;
    if file.read(&mut [0]).ok() != Some(0)
        || !file.metadata().as_ref().is_ok_and(unchanged)
        || !fs::metadata(path).as_ref().is_ok_and(unchanged)
    {
        return Err(AppError::new("LUKS keyfile changed while reading."));
    }
    Ok(bytes)
}

pub(crate) fn validate(passphrase: Option<&str>, keyfile: Option<&Path>) -> AppResult<()> {
    if passphrase.is_some() && keyfile.is_some() {
        return Err(AppError::new(
            "Choose either a password or a keyfile, never both together.",
        ));
    }
    if let Some(passphrase) = passphrase {
        if passphrase.is_empty() || passphrase.contains(['\0', '\n', '\r']) {
            return Err(AppError::new(
                "Passphrase must be non-empty and contain no NUL or newline characters.",
            ));
        }
    }
    if let Some(path) = keyfile {
        #[cfg(target_os = "linux")]
        let file = pin_keyfile(path)?;
        // O_NONBLOCK prevents a mistakenly selected FIFO from hanging validation.
        #[cfg(not(target_os = "linux"))]
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|e| AppError::io("Failed to read keyfile", e))?;
        let metadata = file
            .metadata()
            .map_err(|e| AppError::io("Failed to inspect keyfile", e))?;
        if !metadata.is_file() || metadata.len() == 0 {
            return Err(AppError::new("Keyfile must be a non-empty regular file."));
        }
    }
    Ok(())
}

pub(crate) fn validate_request(command: &CommandAction) -> AppResult<()> {
    if matches!(command, CommandAction::Mount(c) if c.readonly) {
        return Err(AppError::new(
            "Read-only mode has been removed. Mount access follows filesystem/driver capability.",
        ));
    }
    let (passphrase, keyfile, kind, target) = match command {
        CommandAction::Create(c) => (
            c.passphrase.as_deref(),
            c.keyfile.as_deref(),
            c.volume_type,
            Some(c.target.as_path()),
        ),
        CommandAction::Mount(c) => (
            c.passphrase.as_deref(),
            c.keyfile.as_deref(),
            c.volume_type,
            None,
        ),
        CommandAction::Unmount(_) => return Ok(()),
        CommandAction::Keyslots(c) => {
            use crate::KeyslotOperation;
            if !cfg!(target_os = "linux") {
                return Err(AppError::new("LUKS keyslot management requires Linux."));
            }
            if c.privilege_mode == crate::PrivilegeMode::Unprivileged {
                return Err(AppError::new(
                    "LUKS keyslot management requires Privileged mode.",
                ));
            }
            if c.slot.is_some_and(|slot| slot > 31) {
                return Err(AppError::new("Keyslot must be between 0 and 31."));
            }
            validate(c.passphrase.as_deref(), c.keyfile.as_deref())?;
            validate(c.new_passphrase.as_deref(), c.new_keyfile.as_deref())?;
            if c.operation != KeyslotOperation::Add
                && (c.new_passphrase.is_some() || c.new_keyfile.is_some())
            {
                return Err(AppError::new(
                    "New credentials are valid only when adding a keyslot.",
                ));
            }
            if c.operation == KeyslotOperation::List
                && (c.slot.is_some() || c.passphrase.is_some() || c.keyfile.is_some())
            {
                return Err(AppError::new(
                    "Listing keyslots does not take a slot or credentials.",
                ));
            }
            if c.operation == KeyslotOperation::Remove && c.slot.is_none() {
                return Err(AppError::new("Choose the keyslot to remove."));
            }
            for keyfile in [c.keyfile.as_deref(), c.new_keyfile.as_deref()]
                .into_iter()
                .flatten()
            {
                ensure_distinct_target(&c.source, keyfile)?;
            }
            return Ok(());
        }
    };
    validate(passphrase, keyfile)?;
    if keyfile.is_some()
        && !matches!(
            kind,
            VolumeType::Auto
                | VolumeType::Luks
                | VolumeType::Luks1
                | VolumeType::Veracrypt
                | VolumeType::Geli
                | VolumeType::Pefs
        )
    {
        return Err(AppError::new(
            "Keyfile authentication is supported for LUKS, VeraCrypt, GELI and PEFS only.",
        ));
    }
    if let (Some(keyfile), Some(target)) = (keyfile, target) {
        ensure_distinct_target(target, keyfile)?;
    }
    Ok(())
}

pub(crate) fn ensure_distinct_target(target: &Path, keyfile: &Path) -> AppResult<()> {
    let key = fs::metadata(keyfile).map_err(|e| AppError::io("Failed to inspect keyfile", e))?;
    if fs::metadata(target)
        .ok()
        .is_some_and(|m| m.dev() == key.dev() && m.ino() == key.ino())
    {
        return Err(AppError::new(
            "Container target must not be the keyfile or a hard link to it.",
        ));
    }
    Ok(())
}

/// VeraCrypt treats commas as separators and double commas as a literal comma.
pub(crate) fn veracrypt_keyfiles(keyfile: Option<&Path>) -> AppResult<std::ffi::OsString> {
    match keyfile {
        None => Ok("".into()),
        Some(path) => {
            let path =
                fs::canonicalize(path).map_err(|e| AppError::io("Failed to resolve keyfile", e))?;
            let value = path
                .to_str()
                .ok_or_else(|| AppError::new("VeraCrypt keyfile path must be valid UTF-8."))?;
            Ok(value.replace(',', ",,").into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_readonly_selection_is_rejected_before_credentials_or_routing() {
        let mut command: CommandAction = serde_json::from_value(serde_json::json!({
            "action":"mount", "source":"missing-vault", "mountpoint":"missing-mount",
            "tag":null, "volume_type":"auto", "passphrase":""
        })).unwrap();
        if let CommandAction::Mount(c) = &mut command {
            c.readonly = true;
        }
        assert!(validate_request(&command).unwrap_err().message.contains("Read-only mode has been removed"));
    }

    #[test]
    fn rejects_combined_and_invalid_credentials() {
        assert!(validate(Some("password"), Some(Path::new("missing")))
            .unwrap_err()
            .message
            .contains("never both"));
        for value in ["", "a\0b", "a\nb", "a\rb"] {
            assert!(validate(Some(value), None).is_err());
        }
        assert!(validate(Some("  密碼  "), None).is_ok());
        assert!(validate(None, Some(Path::new("/dev/null"))).is_err());
        assert!(validate(None, Some(Path::new("/missing/keyfile"))).is_err());
        assert!(validate(None, None).is_ok()); // interactive password entry
    }
    #[test]
    fn key_generation_rejects_existing_entries_before_staging() {
        let root = tempfile::tempdir().unwrap();
        let key = root.path().join("existing");
        generate_keyfile(&key).unwrap();
        let original = fs::read(&key).unwrap();
        assert_eq!(original.len(), 32);
        let link = root.path().join("link");
        let missing = root.path().join("missing");
        std::os::unix::fs::symlink(&missing, &link).unwrap();
        for path in [&key, &link] {
            assert_eq!(
                generate_keyfile(path).unwrap_err().message,
                "Key file destination already exists."
            );
        }
        assert_eq!(fs::read(key).unwrap(), original);
        assert_eq!(fs::read_link(link).unwrap(), missing);
        assert!(!missing.exists());
    }

    #[test]
    fn keyfiles_are_binary_and_cannot_be_overwritten_by_create() {
        let root = std::env::temp_dir().join(format!("lurker-credentials-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let key = root.join("key, with spaces.bin");
        fs::write(&key, [0, 255, 10, 13, 128]).unwrap();
        assert!(validate(None, Some(&key)).is_ok());
        assert!(veracrypt_keyfiles(Some(&key))
            .unwrap()
            .to_string_lossy()
            .contains("key,, with spaces.bin"));
        assert!(ensure_distinct_target(&key, &key).is_err());
        let alias = root.join("hardlink");
        fs::hard_link(&key, &alias).unwrap();
        assert!(ensure_distinct_target(&alias, &key).is_err());
        assert!(ensure_distinct_target(&root.join("new-container"), &key).is_ok());
        let empty = root.join("empty");
        fs::write(&empty, []).unwrap();
        assert!(validate(None, Some(&empty)).is_err());
        assert!(validate(None, Some(&root)).is_err());
        let fifo = root.join("fifo");
        use std::os::unix::ffi::OsStrExt;
        let fifo_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_path.as_ptr(), 0o600) }, 0);
        assert!(validate(None, Some(&fifo)).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
