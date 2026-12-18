//! Login-user adapter for the private cryptsetup worker. Never activate a mapper.
//! Only the foreground provider owns the volume key and the source lock.
use super::*;
const MAX_CREDENTIAL: usize = 8 * 1024 * 1024;

pub(super) fn credential(password: &str, keyfile: Option<&Path>) -> AppResult<Zeroizing<Vec<u8>>> {
    let Some(path) = keyfile else {
        if password.is_empty() || password.len() > MAX_CREDENTIAL {
            return Err(AppError::new("Invalid LUKS credential length."));
        }
        return Ok(Zeroizing::new(password.as_bytes().to_vec()));
    };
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
        .map_err(|e| AppError::io("Pin LUKS credential", e.into()))?,
    );
    let meta = pin
        .metadata()
        .map_err(|e| AppError::io("Inspect LUKS credential", e))?;
    if !password.is_empty() || !meta.is_file() || !(1..=MAX_CREDENTIAL as u64).contains(&meta.len())
    {
        return Err(AppError::new(
            "Expected one nonempty LUKS keyfile of at most 8 MiB.",
        ));
    }
    let mut file = File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
        .map_err(|e| AppError::io("Read pinned LUKS credential", e))?;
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

pub(super) fn format(path: &Path, mib: u64, create: &CreateCommand, bytes: &[u8]) -> AppResult<File> {
    require_login_user(crate::effective_uid())?;
    let len = mib
        .checked_mul(1024 * 1024)
        .ok_or_else(|| AppError::new("Invalid vault size."))?;
    let tool = crate::trusted_system_executable("cryptsetup")?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| AppError::io("Create LUKS staging file", e))?;
    file.set_len(len)
        .map_err(|e| AppError::io("Size LUKS staging file", e))?;
    let luks1 = create.volume_type == VolumeType::Luks1;
    let args = crate::workflow::userspace_luks_format_args(create.cipher, luks1);
    // Reopen the exact staging inode through a live descriptor. The child's
    // standard input is the only credential channel, including binary keys.
    let target = format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd());
    let mut child = Command::new(&tool)
        .args(&args)
        .args([
            "--batch-mode",
            "--key-file",
            "-",
            "--keyfile-size",
            &bytes.len().to_string(),
            "luksFormat",
            &target,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| AppError::io("Start cryptsetup luksFormat", e))?;
    let sent = child.stdin.take().unwrap().write_all(bytes);
    let status = child
        .wait()
        .map_err(|e| AppError::io("Wait for cryptsetup", e))?;
    if !status.success() || sent.is_err() {
        return Err(AppError::new("Login-user LUKS formatting failed."));
    }
    file.sync_all()
        .map_err(|e| AppError::io("Sync LUKS header", e))?;
    crate::linux_source::verify_path_identity(&file, path)?;
    let mut dump = Command::new(tool);
    dump.env("LC_ALL", "C").arg("luksDump");
    if !luks1 {
        dump.arg("--dump-json-metadata");
    }
    let output = dump
        .arg(&target)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| AppError::io("Read freshly formatted LUKS profile", e))?;
    let matches = if luks1 {
        luks1_profile_matches(&output.stdout, create.cipher, len)
    } else {
        profile_matches(&output.stdout, create.cipher)
    };
    if !output.status.success() || !matches {
        return Err(AppError::new(
            "The recorded LUKS profile differs from the requested costs or geometry.",
        ));
    }
    crate::linux_source::verify_path_identity(&file, path)?;
    Ok(file)
}

// Validate the stock formatter's report for a fresh image only. The worker
// separately uses upstream crypt_load for every unlock, including imports.
fn luks1_profile_matches(data: &[u8], cipher: crate::CreateCipher, len: u64) -> bool {
    let Ok(text) = std::str::from_utf8(data) else {
        return false;
    };
    let field = |name: &str| {
        let mut values = text.lines().filter_map(|line| {
            let (key, value) = line.trim().split_once(':')?;
            (key == name).then(|| value.trim())
        });
        let value = values.next()?;
        values.next().is_none().then_some(value)
    };
    let number = |name| field(name)?.parse::<u64>().ok();
    field("Version") == Some("1")
        && field("Cipher name") == Some(cipher.as_str())
        && field("Cipher mode") == Some("xts-plain64")
        && field("Hash spec") == Some("sha512")
        && number("MK bits") == Some(512)
        && matches!(number("MK iterations"), Some(1000..=4_000_000))
        && matches!(number("Iterations"), Some(100_000..=64_000_000))
        && number("AF stripes") == Some(4000)
        && number("Payload offset").is_some_and(|n| (8..len / 512).contains(&n))
        && field("Key Slot 0") == Some("ENABLED")
        && (1..8).all(|i| field(&format!("Key Slot {i}")) == Some("DISABLED"))
}

fn profile_matches(data: &[u8], cipher: crate::CreateCipher) -> bool {
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(data) else {
        return false;
    };
    let slot = &doc["keyslots"]["0"];
    let kdf = &slot["kdf"];
    let segment = &doc["segments"]["0"];
    let args = crate::workflow::userspace_luks_format_args(cipher, false);
    let arg = |name: &str| {
        args.windows(2)
            .find(|p| p[0] == name)
            .and_then(|p| p[1].to_str())
    };
    let number = |name: &str| arg(name).and_then(|v| v.parse::<u64>().ok());
    doc["keyslots"].as_object().is_some_and(|m| m.len() == 1)
        && doc["segments"].as_object().is_some_and(|m| m.len() == 1)
        && slot["key_size"] == 64
        && kdf["cpus"].as_u64().is_some_and(|n| (1..=4).contains(&n))
        && kdf["type"] == "argon2id"
        && kdf["time"].as_u64().is_some_and(|t| t >= 4)
        && kdf["memory"].as_u64() == number("--pbkdf-memory")
        && number("--pbkdf-parallel").is_none_or(|n| kdf["cpus"] == n)
        && segment["encryption"].as_str() == arg("-c")
        && segment["sector_size"].as_u64().is_some_and(|n| {
            matches!(n, 512 | 4096) && number("--sector-size").is_none_or(|s| n == s)
        })
}

pub(super) fn open(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    secret: &str,
    keyfile: Option<&Path>,
) -> AppResult<()> {
    let bytes = credential(secret, keyfile)?;
    serve(tools, dir, session, &bytes)
}

fn notice(dir: &Path, name: &str, expected: &[u8]) -> AppResult<bool> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name))
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(AppError::io("Inspect LUKS provider notice", e)),
    };
    let m = file
        .metadata()
        .map_err(|e| AppError::io("Verify provider notice", e))?;
    let mut buf = vec![0; expected.len()];
    if !m.is_file()
        || m.uid() != crate::effective_uid()
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() != buf.len() as u64
        || file
            .take(expected.len() as u64)
            .read_exact(&mut buf)
            .is_err()
        || buf != expected
    {
        return Err(AppError::new("Untrusted LUKS provider notice."));
    }
    Ok(true)
}

pub(super) fn owns_mount(dir: &Path, mount: &MountInfo, readonly: bool) -> AppResult<bool> {
    Ok(mount.mount_point == dir.join("raw")
        && mount.fs_type == "fuse.lurker-luks"
        && mount.source.as_deref() == Some(Path::new("lurker-luks"))
        && mount.readonly == readonly
        && notice(
            dir,
            "crypto-mount",
            format!("{}\n", mount.mount_id).as_bytes(),
        )?)
}

pub(super) fn serve(
    tools: &Tools,
    dir: &Path,
    session: &mut Session,
    bytes: &[u8],
) -> AppResult<()> {
    require_login_user(crate::effective_uid())?;
    let raw = dir.join("raw");
    if mount_at(&raw)?.is_some() || dir.join("crypto-mount").try_exists().unwrap_or(true) {
        return Err(AppError::new("LUKS session path already in use."));
    }
    let mut cmd = Command::new(&tools.crypto);
    cmd.arg("--serve")
        .arg(crate::actions::method_name(session.provider.method()))
        .arg(&session.source)
        .arg(session.source_device.to_string())
        .arg(session.source_inode.to_string())
        .arg(&raw)
        .arg(if session.readonly { "ro" } else { "rw" })
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // SAFETY: the child only makes an async-signal-safe setsid call.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| AppError::io("Start private LUKS provider", e))?;
    session.crypto_process = process_identity(child.id());
    let mut original_mount = None;
    let attempt = (|| {
        if session.crypto_process.is_none() {
            return Err(AppError::new("Cannot identify the LUKS worker."));
        }
        save_session(dir, session)?;
        let deadline = Instant::now() + READY_TIMEOUT;
        // Keep credentials out of the pipe until the private worker has
        // verified its mount. A lock failure or stale helper gets no secret.
        let bound = loop {
            if child
                .try_wait()
                .map_err(|e| AppError::io("Check LUKS provider", e))?
                .is_some()
                || Instant::now() >= deadline
            {
                return Err(AppError::new(
                    "LUKS worker failed to bind its private mount.",
                ));
            }
            if let Some(mount) = mount_at(&raw)? {
                if owns_mount(dir, &mount, session.readonly)? {
                    original_mount = Some(mount.mount_id);
                    break mount.mount_id;
                }
            }
            thread::sleep(Duration::from_millis(25));
        };
        let mut pipe = child.stdin.take().unwrap();
        let fd = pipe.as_raw_fd();
        // SAFETY: only change the write end of the child's private input pipe.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(AppError::io(
                "Bound the provider input pipe",
                std::io::Error::last_os_error(),
            ));
        }
        let mut left = bytes;
        while !left.is_empty() {
            if Instant::now() >= deadline {
                return Err(AppError::new("LUKS credential delivery timed out."));
            }
            match pipe.write(left) {
                Ok(0) => return Err(AppError::new("LUKS provider closed its input.")),
                Ok(n) => left = &left[n..],
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10))
                }
                Err(e) => return Err(AppError::io("Deliver LUKS credential", e)),
            }
        }
        drop(pipe);
        loop {
            if child
                .try_wait()
                .map_err(|e| AppError::io("Check LUKS provider", e))?
                .is_some()
            {
                return Err(AppError::new(
                    "LUKS provider refused the source, protection policy or credential.",
                ));
            }
            if notice(dir, "crypto-ready", b"ready\n")? {
                let mount = mount_at(&raw)?
                    .ok_or_else(|| AppError::new("Missing the expected LUKS raw mount."))?;
                if bound != mount.mount_id || !owns_mount(dir, &mount, session.readonly)? {
                    return Err(AppError::new("LUKS raw mount changed during unlock."));
                }
                session.raw_mount_id = Some(bound);
                save_session(dir, session)?;
                if !session.provider.raw(dir).is_file() {
                    return Err(AppError::new("LUKS view unavailable."));
                }
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(AppError::new("LUKS startup timed out."));
            }
            thread::sleep(Duration::from_millis(25));
        }
    })();
    if attempt.is_err() && session.raw_mount_id.is_none() {
        // Before activation no decrypted view was handed to a consumer.
        let _ = child.kill();
        child
            .wait()
            .map_err(|e| AppError::io("Reap failed LUKS provider", e))?;
        if let Some(mount) = mount_at(&raw)? {
            if original_mount.is_some_and(|id| id != mount.mount_id)
                || !owns_mount(dir, &mount, session.readonly)?
            {
                return Err(AppError::new(
                    "Unidentified mount after failed LUKS startup. Session retained.",
                ));
            }
            checked(
                Command::new(&tools.fusermount).arg("-u").arg(&raw),
                None,
                None,
            )?;
            if mount_at(&raw)?.is_some() {
                return Err(AppError::new(
                    "LUKS startup mount still present. Session retained.",
                ));
            }
        }
        session.crypto_process = None;
        save_session(dir, session)?;
    }
    attempt
}

pub(super) fn confirm_stop(dir: &Path, identity: &ProcessIdentity) -> AppResult<()> {
    let deadline = Instant::now() + DRAIN_TIMEOUT;
    while process_alive(identity) {
        if Instant::now() >= deadline {
            return Err(AppError::new(
                "LUKS ciphertext is still draining. Retry close.",
            ));
        }
        thread::sleep(Duration::from_millis(25));
    }
    // SAFETY: reap only the known child when this is still its parent.
    unsafe {
        libc::waitpid(identity.pid as i32, std::ptr::null_mut(), libc::WNOHANG);
    }
    if !notice(dir, "crypto-stopped", b"clean\n")? {
        return Err(AppError::new(
            "Missing successful LUKS ciphertext sync and close. Session retained.",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn raw_mount_requires_a_private_matching_worker_receipt() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path();
        let mut mount = MountInfo {
            mount_id: 755,
            readonly: true,
            mount_point: dir.join("raw"),
            source: Some("lurker-luks".into()),
            fs_type: "fuse.lurker-luks".into(),
        };
        assert!(!owns_mount(dir, &mount, true).unwrap());
        let receipt = dir.join("crypto-mount");
        fs::write(&receipt, b"755\n").unwrap();
        fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(owns_mount(dir, &mount, true).unwrap());
        assert!(!owns_mount(dir, &mount, false).unwrap());
        mount.mount_id += 1;
        assert!(owns_mount(dir, &mount, true).is_err());
        mount.mount_id -= 1;
        mount.source = Some("other".into());
        assert!(!owns_mount(dir, &mount, true).unwrap());
        mount.source = Some("lurker-luks".into());
        fs::hard_link(&receipt, dir.join("alias")).unwrap();
        assert!(owns_mount(dir, &mount, true).is_err());
    }

    /// Development control only. Exercise the private implementation before
    /// admitting a new public route. Never use the operator's session registry.
    #[test]
    #[ignore = "requires an assigned disposable Linux guest, FUSE, LKL and a private empty test directory"]
    fn disposable_user_btrfs_round_trip() {
        let root = PathBuf::from(std::env::var_os("LURKER_DISPOSABLE_VAULT_TEST").unwrap());
        require_login_user(crate::effective_uid()).unwrap();
        assert_eq!(root.canonicalize().unwrap(), root);
        let m = root.symlink_metadata().unwrap();
        assert!(m.is_dir() && m.uid() == crate::effective_uid() && m.mode() & 0o777 == 0o700);
        assert!(root.read_dir().unwrap().next().is_none());
        let kind = match std::env::var("LURKER_TEST_METHOD").unwrap().as_str() {
            "luks1" => VolumeType::Luks1,
            "luks2" => VolumeType::Luks,
            _ => panic!("choose one LUKS version"),
        };
        let tools = Tools::for_operation(kind, true, true).unwrap();
        let runtime = Runtime {
            path: root.clone(),
            _lock: File::open(&root).unwrap(),
        };
        let image = root.join("disposable.luks");
        let view = root.join("plain");
        let cipher = crate::CreateCipher::parse(
            &std::env::var("LURKER_TEST_CIPHER").unwrap_or_else(|_| "aes".into()),
        )
        .unwrap();
        let mut passphrase = Zeroizing::new(String::new());
        let key = match std::env::var("LURKER_TEST_CREDENTIAL")
            .unwrap_or_else(|_| "keyfile".into())
            .as_str()
        {
            "keyfile" => {
                let key = root.join("credential");
                let mut binary = Zeroizing::new([0u8; 64]);
                File::open("/dev/urandom")
                    .unwrap()
                    .read_exact(binary.as_mut())
                    .unwrap();
                binary[4..6].copy_from_slice(b"\0\n");
                let mut file = OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(&key)
                    .unwrap();
                file.write_all(binary.as_ref()).unwrap();
                Some(key)
            }
            "passphrase" => {
                passphrase.push_str("  ");
                passphrase.push_str(&Zeroizing::new(crate::generate_passphrase().unwrap()));
                passphrase.push_str("  ");
                None
            }
            _ => panic!("choose a test credential class"),
        };
        let mode = PrivilegeMode::Unprivileged;
        let create_cmd = CreateCommand {
            target: image.clone(),
            size_gb: Some("0.5".into()),
            force: false,
            source_kind: SourceKind::File,
            volume_type: kind,
            keyfile: key.clone(),
            privilege_mode: mode,
            peer_sources: vec![],
            cipher,
            filesystem: Some(crate::CreateFilesystem::Btrfs),
            passphrase: key.is_none().then(|| passphrase.to_string()),
        };
        create(&runtime, &tools, create_cmd, Output::silent()).unwrap();
        assert_eq!(crate::actions::file_method_hint(&image), Some(kind));
        let close = || {
            let cmd = UnmountCommand {
                assert_file_vault: false,
                target: image.clone(),
                tag: None,
                volume_type: kind,
                force: false,
                privilege_mode: mode,
            };
            unmount(&runtime, &tools, cmd, Output::silent(), true).unwrap();
            assert!(runtime.sessions().unwrap().is_empty());
            assert!(!view.exists());
        };
        for round in 0..3 {
            let cmd = MountCommand {
                source: image.clone(),
                mountpoint: view.clone(),
                volume_type: kind,
                privilege_mode: mode,
                tag: None,
                allow_degraded: false,
                peer_sources: vec![],
                passphrase: key.is_none().then(|| passphrase.to_string()),
                keyfile: key.clone(),
                open_only: round == 0,
                readonly: false,
            };
            mount(&runtime, &tools, cmd, Output::silent()).unwrap();
            let records = runtime.sessions().unwrap();
            assert_eq!(records.len(), 1);
            let session = &records[0].1;
            assert_eq!(session.provider.method(), kind);
            assert!(session.crypto_process.as_ref().is_some_and(process_alive));
            assert!(crate::linux_source::lock_file_source(&image).is_err());
            let payload = view.join("payload");
            if round == 0 {
                assert!(!view.exists());
                assert!(session.filesystem_mount_id.is_none());
            } else if round == 1 {
                assert_eq!(view.metadata().unwrap().uid(), crate::effective_uid());
                fs::write(&payload, b"independent reopen").unwrap();
                File::open(&payload).unwrap().sync_all().unwrap();
            } else {
                assert_eq!(fs::read(&payload).unwrap(), b"independent reopen");
            }
            close();
        }
        // Confirm the published header still accepts the exact original
        // credential via the installed stock engine, with no mapping.
        let mut check = Command::new(crate::trusted_system_executable("cryptsetup").unwrap())
            .args([
                "open",
                "--type",
                crate::actions::method_name(kind),
                "--test-passphrase",
                "--key-file",
                "-",
            ])
            .arg(&image)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let bytes = credential(&passphrase, key.as_deref()).unwrap();
        check.stdin.take().unwrap().write_all(&bytes).unwrap();
        drop(bytes);
        assert!(check.wait().unwrap().success());
        if let Some(key) = key {
            fs::remove_file(key).unwrap();
        }
        fs::remove_file(image).unwrap();
        assert!(root.read_dir().unwrap().next().is_none());
    }

    #[test]
    fn binary_credentials_and_shutdown_records_are_exact() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("key");
        fs::write(&p, b"a\0\nb").unwrap();
        assert_eq!(&**credential("", Some(&p)).unwrap(), b"a\0\nb");
        assert!(credential("also", Some(&p)).is_err());
        assert!(!notice(d.path(), "crypto-stopped", b"clean\n").unwrap());
        std::os::unix::fs::symlink(&p, d.path().join("crypto-stopped")).unwrap();
        assert!(notice(d.path(), "crypto-stopped", b"clean\n").is_err());
    }
    #[test]
    fn keyfile_pin_allows_regular_aliases_but_refuses_magic_links_and_special_files() {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        let alias = dir.path().join("alias");
        fs::write(&key, b"one\0two").unwrap();
        std::os::unix::fs::symlink(&key, &alias).unwrap();
        assert_eq!(&**credential("", Some(&alias)).unwrap(), b"one\0two");
        let open = File::open(&key).unwrap();
        let indirect = PathBuf::from(format!("/proc/self/fd/{}", open.as_raw_fd()));
        assert!(credential("", Some(&indirect)).is_err());
        let socket = dir.path().join("socket");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(credential("", Some(&socket)).is_err());
        assert!(credential("", Some(dir.path())).is_err());
    }

    #[test]
    fn fresh_luks1_must_report_the_selected_profile_and_one_slot() {
        let mut dump = "Version: 1\nCipher name: serpent\nCipher mode: xts-plain64\nHash spec: sha512\nPayload offset: 4096\nMK bits: 512\nMK iterations: 13000\nKey Slot 0: ENABLED\n\tIterations: 1400000\n\tAF stripes: 4000\n".to_string();
        for i in 1..8 {
            dump.push_str(&format!("Key Slot {i}: DISABLED\n"));
        }
        let valid = |text: &str| {
            luks1_profile_matches(text.as_bytes(), crate::CreateCipher::Serpent, 512 << 20)
        };
        assert!(valid(&dump));
        for (from, to) in [
            ("serpent", "aes"),
            ("sha512", "sha256"),
            ("1400000", "99999"),
            ("512\nMK", "256\nMK"),
            ("4096", "1048576"),
            ("Slot 6: DISABLED", "Slot 6: ENABLED"),
            ("4000\n", "3999\n"),
        ] {
            assert!(!valid(&dump.replace(from, to)), "{from}");
        }
        assert!(!valid(&(dump + "Cipher name: serpent\n")));
    }

    #[test]
    fn reduced_memory_and_wrong_geometry_are_refused() {
        let mut doc = serde_json::json!({"keyslots":{"0":{"key_size":64,"kdf":{"type":"argon2id","time":4,"memory":1048576,"cpus":4}}},"segments":{"0":{"encryption":"twofish-xts-plain64","sector_size":4096}}});
        let valid = |v: &serde_json::Value| {
            profile_matches(v.to_string().as_bytes(), crate::CreateCipher::Twofish)
        };
        assert!(valid(&doc));
        doc["segments"]["0"]["sector_size"] = 512.into();
        assert!(!valid(&doc));
        doc["segments"]["0"]["sector_size"] = 4096.into();
        doc["keyslots"]["0"]["kdf"]["memory"] = 65536.into();
        assert!(!valid(&doc));
    }
}
