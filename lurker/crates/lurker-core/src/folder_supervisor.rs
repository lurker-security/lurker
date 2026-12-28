//! Private login-user monitor: persist the backend's real exit result after
//! the mounting frontend exits. Credentials stay on pipes and are redacted
//! before bounded diagnostics reach the session directory.
use super::*;
use std::os::unix::process::ExitStatusExt;

#[cfg(any(target_os = "openbsd", test))]
#[path = "folder/openbsd/startup.rs"]
pub(super) mod openbsd_startup;

const OUTPUT_LIMIT: usize = 131072;
const DIAGNOSTIC_LIMIT: usize = 8192;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ManagedFailure {
    Unlock,
    Prepare,
}

#[cfg(any(target_os = "freebsd", test))]
fn managed_failure(stdout: &[u8]) -> Option<ManagedFailure> {
    // Only the adapter's sole, complete pre-mount receipt is authoritative.
    // Classify it before credential redaction can alter the protocol bytes.
    match stdout {
        b"{\"protocol\":1,\"status\":\"unlock-failed\"}\n" => Some(ManagedFailure::Unlock),
        b"{\"protocol\":1,\"status\":\"prepare-failed\"}\n" => Some(ManagedFailure::Prepare),
        _ => None,
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct BackendResult {
    code: Option<i32>,
    signal: Option<i32>,
    closed_ack: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    managed_failure: Option<ManagedFailure>,
    diagnostic: String,
}

#[cfg(any(target_os = "freebsd", all(test, target_os = "linux")))]
pub(super) fn failed_before_mount(dir: &Path) -> AppResult<Option<ManagedFailure>> {
    Ok(match read_record::<BackendResult>(dir, "backend-result.json")? {
        Some(result) if result.code == Some(1) && result.signal.is_none() && !result.closed_ack => {
            result.managed_failure
        }
        _ => None,
    })
}

pub(super) fn write_record<T: Serialize>(dir: &Path, name: &str, record: &T) -> AppResult<()> {
    let temporary = dir.join(format!(".{name}-{}", nonce()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|e| AppError::io("Cannot create backend result", e))?;
    serde_json::to_writer(&mut file, record)
        .map_err(|_| AppError::new("Cannot encode backend result"))?;
    file.sync_all()
        .map_err(|e| AppError::io("Cannot sync backend result", e))?;
    fs::rename(&temporary, dir.join(name))
        .map_err(|e| AppError::io("Cannot publish backend result", e))?;
    sync_dir(dir)
}

pub(super) fn read_record<T: serde::de::DeserializeOwned>(
    dir: &Path,
    name: &str,
) -> AppResult<Option<T>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name))
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(AppError::io("Cannot read backend result", e)),
    };
    let m = file
        .metadata()
        .map_err(|e| AppError::io("Cannot inspect backend result", e))?;
    if !m.is_file()
        || m.uid() != crate::effective_uid()
        || m.mode() & 0o077 != 0
        || m.nlink() != 1
        || m.len() > 65536
    {
        return Err(AppError::new(
            "Backend result must be a bounded private regular file.",
        ));
    }
    serde_json::from_reader(file.take(65537))
        .map(Some)
        .map_err(|_| AppError::new("Malformed backend result; preserve the session."))
}

fn acknowledged(bytes: &[u8], status: &str) -> bool {
    bytes.split_inclusive(|byte| *byte == b'\n').any(|line| {
        line.ends_with(b"\n") && serde_json::from_slice::<serde_json::Value>(line)
            .is_ok_and(|value| value == serde_json::json!({"protocol": 1, "status": status}))
    })
}

fn collect(mut pipe: impl Read, mut ready: Option<PathBuf>) -> Vec<u8> {
    let mut captured = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) => return captured,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return captured,
            Ok(count) => {
                captured.extend_from_slice(
                    &chunk[..count.min(OUTPUT_LIMIT.saturating_sub(captured.len()))],
                );
                if let Some(dir) = ready.as_ref() {
                    if acknowledged(&captured, "mounted")
                        && write_record(dir, "backend-ready.json", &true).is_ok()
                    {
                        ready = None;
                    }
                }
            }
        }
    }
}

fn diagnostic(mut bytes: Vec<u8>, secret: &[u8]) -> String {
    // A bounded reader may end partway through an echoed password. Remove that
    // suffix as well as complete occurrences, before decoding or truncating.
    for length in (1..secret.len()).rev() {
        if bytes.ends_with(&secret[..length]) {
            bytes.truncate(bytes.len() - length);
            break;
        }
    }
    let mut clean = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        if !secret.is_empty() && bytes[offset..].starts_with(secret) {
            clean.extend_from_slice(b"<redacted>");
            offset += secret.len();
        } else {
            clean.push(bytes[offset]);
            offset += 1;
        }
    }
    let text = String::from_utf8_lossy(&clean);
    text.chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .take(DIAGNOSTIC_LIMIT)
        .collect()
}

fn session_for_directory(root: &Path, canonical_dir: &Path) -> AppResult<Session> {
    // macOS exposes /tmp through /private/tmp. Compare paths from one canonical
    // root rather than rejecting a validated session solely for that OS alias.
    let root = fs::canonicalize(root)
        .map_err(|e| AppError::io("Cannot resolve folder runtime directory", e))?;
    session_snapshot(&root)?
        .into_iter()
        .find(|(path, _)| path == canonical_dir)
        .map(|(_, session)| session)
        .ok_or_else(|| AppError::new("Supervisor requires an existing private folder session."))
}

fn run(dir: PathBuf, executable: PathBuf, initializing: bool, descriptor: Option<i32>) -> AppResult<()> {
    if crate::effective_uid() == 0 && !cfg!(any(target_os = "openbsd", target_os = "dragonfly")) {
        return Err(AppError::new(
            "Folder supervisor must run as the login user.",
        ));
    }
    let dir =
        fs::canonicalize(dir).map_err(|e| AppError::io("Cannot resolve folder session", e))?;
    let session = session_for_directory(&runtime_path()?, &dir)?;
    if find_program(session.backend)? != executable {
        return Err(AppError::new(
            "Supervisor backend differs from the selected private executable.",
        ));
    }
    #[cfg(target_os = "openbsd")]
    if session.backend != VolumeType::Cryfs || crate::effective_uid() != 0 { return Err(AppError::new("Only authorized OpenBSD CryFS may use a privileged supervisor.")); }
    #[cfg(target_os = "openbsd")]
    openbsd::validate_backend(&executable)?;
    #[cfg(target_os = "dragonfly")]
    {
        if !matches!(session.backend, VolumeType::Gocryptfs | VolumeType::Cryfs | VolumeType::Cryptomator)
            || session.dragonfly.as_ref().is_none_or(|binding| binding.initializing != initializing)
            || (initializing && session.backend != VolumeType::Cryfs) {
            return Err(AppError::new("Only an authorized DragonFly directory mount may use this supervisor."));
        }
        dragonfly::validate_backend(&executable)?;
    }
    let held_fence = fence::inherited(descriptor, &session)?;
    let mut password = Vec::new();
    std::io::stdin()
        .take(65538)
        .read_to_end(&mut password)
        .map_err(|e| AppError::io("Cannot read supervisor credential pipe", e))?;
    if password.last() != Some(&b'\n') || password.len() > 65537 {
        return Err(AppError::new("Invalid supervisor credential transport."));
    }
    password.pop();
    let secret = std::str::from_utf8(&password)
        .map_err(|_| AppError::new("Invalid credential encoding."))?;
    crate::credentials::validate(Some(secret), None)?;
    let mut args = mount_args(
        session.backend,
        &session.source,
        &session.mountpoint,
        session.readonly,
    )?;
    if held_fence.is_some() { args.push("--fenced-mountpoint".into()); }
    #[cfg(target_os = "freebsd")]
    if session.managed.is_some() {
        args.push("--managed-close".into());
        args.push(dir.clone().into_os_string());
    }
    if initializing && session.backend == VolumeType::Cryfs {
        args.splice(
            0..0,
            ["--cipher", "aes-256-gcm", "--blocksize", "16384"].map(OsString::from),
        );
    }
    let mut command = backend_command(session.backend, &executable);
    #[cfg(target_os = "dragonfly")]
    let mut native = match dragonfly::prepare(&dir, &session, &mut command, &mut args) {
        Ok(held) => held,
        Err(error) => {
            // No backend or native mount has been started. Preserve a failed
            // result so the frontend can retire this unmounted startup after
            // observing this monitor's exit, as it does for spawn failures.
            write_record(&dir, "backend-result.json", &BackendResult { code: None, signal: None,
                closed_ack: false, managed_failure: None, diagnostic: "Native source/target preparation refused before engine startup.".into() })?;
            return Err(error);
        }
    };
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(target_os = "openbsd")]
    if let Err(error) = openbsd::confine(&mut command, &dir, &session, initializing) {
        openbsd_startup::before_launch(&dir, "prepare", None)?;
        return Err(error);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => {
            #[cfg(target_os = "openbsd")]
            openbsd_startup::before_launch(&dir, "spawn", error.raw_os_error())?;
            #[cfg(not(target_os = "openbsd"))]
            write_record(&dir, "backend-result.json", &BackendResult { code: None, signal: None,
                closed_ack: false, managed_failure: None, diagnostic: "Native backend could not be started.".into() })?;
            if let Some(file) = &held_fence { fence::guard_until_requested(&dir, &session, file)?; }
            return Err(AppError::io("Cannot start monitored backend", error));
        }
    };
    #[cfg(any(target_os = "netbsd", target_os = "openbsd"))]
    let identity = owned_process_identity(&child);
    #[cfg(not(any(target_os = "netbsd", target_os = "openbsd")))]
    let identity = process_identity(child.id());
    if let Some(process) = identity {
        let saved = write_record(&dir, "backend-process.json", &process);
        #[cfg(target_os = "dragonfly")]
        if saved.is_err() {
            let _ = dragonfly::abort_unmounted_start(&mut child);
        }
        saved?;
    } else if held_fence.is_none() {
        #[cfg(target_os = "openbsd")]
        openbsd_startup::early_exit(&dir, &mut child, &password)?;
        #[cfg(target_os = "dragonfly")]
        {
            let status = dragonfly::abort_unmounted_start(&mut child)?;
            write_record(&dir, "backend-result.json", &BackendResult { code: status.code(), signal: status.signal(),
                closed_ack: false, managed_failure: None, diagnostic: "Native startup ended before mount acquisition.".into() })?;
        }
        return Err(AppError::new("Cannot confirm monitored backend identity."));
    }
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AppError::new("Missing backend output pipe."))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| AppError::new("Missing backend diagnostic pipe."))?;
    let ready = (session.backend == VolumeType::Cryptomator).then(|| dir.clone());
    let out = std::thread::spawn(move || collect(stdout, ready));
    let err = std::thread::spawn(move || collect(stderr, None));
    #[cfg(not(target_os = "freebsd"))]
    let send_result = send(&mut child, secret);
    #[cfg(target_os = "freebsd")]
    let send_result = if let Some(lease) = &session.managed {
        (|| {
            lease.validate()?;
            let mut pipe = child.stdin.take().ok_or_else(|| AppError::new("Missing managed credential pipe."))?;
            pipe.write_all(secret.as_bytes()).and_then(|_| pipe.write_all(b"\n"))
                .and_then(|_| pipe.write_all(lease.bootstrap_token().as_bytes()))
                .and_then(|_| pipe.write_all(b"\n"))
                .map_err(|e| AppError::io("Cannot send managed backend credentials", e))
        })()
    } else { send(&mut child, secret) };
    #[cfg(target_os = "dragonfly")]
    let attach_result = if send_result.is_ok() {
        let result = dragonfly::attach(&dir, &session, &child, &mut native);
        if result.is_err() && !native.mounted_possible {
            let _ = dragonfly::abort_unmounted_start(&mut child);
        }
        result
    } else { Ok(()) };
    let status = child
        .wait()
        .map_err(|e| AppError::io("Cannot wait for backend exit", e))?;
    let stdout = out
        .join()
        .map_err(|_| AppError::new("Backend output monitor failed."))?;
    let stderr = err
        .join()
        .map_err(|_| AppError::new("Backend diagnostic monitor failed."))?;
    let closed_ack = acknowledged(&stdout, "closed");
    #[cfg(target_os = "freebsd")]
    let managed_failure = session.managed.as_ref().and_then(|_| managed_failure(&stdout));
    #[cfg(not(target_os = "freebsd"))]
    let managed_failure = None;
    // Redact each stream before joining: either bounded capture may end
    // halfway through a password, independently of the other stream.
    #[cfg(target_os = "freebsd")]
    let (stdout, stderr) = if let Some(lease) = &session.managed {
        // Redact bootstrap credentials independently before password redaction.
        (diagnostic(stdout, lease.bootstrap_token().as_bytes()).into_bytes(),
         diagnostic(stderr, lease.bootstrap_token().as_bytes()).into_bytes())
    } else { (stdout, stderr) };
    #[cfg(target_os = "openbsd")]
    let combined = openbsd_startup::capture(stderr, &password);
    #[cfg(not(target_os = "openbsd"))]
    let combined = format!(
        "{}\n{}",
        diagnostic(stdout, &password),
        diagnostic(stderr, &password)
    );
    let result = BackendResult {
        code: status.code(),
        signal: status.signal(),
        closed_ack,
        managed_failure,
        diagnostic: combined.chars().take(DIAGNOSTIC_LIMIT).collect(),
    };
    password.fill(0);
    write_record(&dir, "backend-result.json", &result)?;
    // The original descriptor must outlive a crash. Only an explicit verified
    // recovery request releases the permission barrier and lets the guardian exit.
    if let Some(file) = &held_fence { fence::guard_until_requested(&dir, &session, file)?; }
    #[cfg(target_os = "dragonfly")]
    attach_result?;
    send_result
}

// Only a mounted session can have pending application writes. Startup also
// checks the exit record, but a failed login must not trigger this warning.
pub(super) fn check_session_close(
    dir: &Path,
    backend: VolumeType,
    writable_on_freebsd: bool,
) -> AppResult<()> {
    check_close(dir, backend).map_err(|mut error| {
        if writable_on_freebsd && backend == VolumeType::Cryfs {
            error.message.push_str(
                " Recent CryFS changes may be missing even after a successful sync. Verify the contents before writing again.",
            );
        }
        error
    })
}

pub(super) fn check_close(dir: &Path, backend: VolumeType) -> AppResult<()> {
    let result = read_record::<BackendResult>(dir, "backend-result.json")?.ok_or_else(|| {
        AppError::new(
            "Directory backend close failed. Backend exit result is unavailable.",
        )
    })?;
    let accepted = if backend == VolumeType::Cryptomator {
        result.closed_ack && result.signal.is_none() && matches!(result.code, Some(0 | 143))
    } else {
        result.code == Some(0) && result.signal.is_none()
    };
    if accepted {
        return Ok(());
    }
    Err(result.close_failure())
}

impl BackendResult {
    fn close_failure(&self) -> AppError {
        AppError::new(format!(
            "Directory backend close failed. Backend did not confirm a clean close (exit {:?}, signal {:?}, close acknowledgment {}).",
            self.code, self.signal, self.closed_ack
        ))
    }

    #[cfg(any(target_os = "freebsd", test))]
    pub(super) fn confirmed_crash(&self) -> Option<AppError> {
        if self.managed_failure.is_some() {
            return None;
        }
        // A missing result, conflicting status or close receipt cannot
        // authorize detaching a managed filesystem without the provider.
        match (self.code, self.signal, self.closed_ack) {
            (None, Some(1..=127), false) | (Some(1..=255), None, false) => Some(self.close_failure()),
            _ => None,
        }
    }
}

#[cfg(target_os = "freebsd")]
pub(super) fn check_managed_close(dir: &Path) -> AppResult<()> {
    let result = read_record::<BackendResult>(dir, "backend-result.json")?
        .ok_or_else(|| AppError::new("Managed backend exit result unavailable."))?;
    if managed_exit_accepted(&result) {
        Ok(())
    } else {
        Err(AppError::new("Managed backend requires natural exit zero and its close acknowledgment."))
    }
}

#[cfg(target_os = "freebsd")]
fn managed_exit_accepted(result: &BackendResult) -> bool {
    result.code == Some(0)
        && result.signal.is_none()
        && result.closed_ack
        && result.managed_failure.is_none()
}

pub(super) fn dispatch() -> Option<i32> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).and_then(|v| v.to_str()) != Some("--lurker-folder-supervisor") {
        return None;
    }
    if args.len() != 5 && args.len() != 6 {
        return Some(64);
    }
    let initializing = match args[4].to_str() {
        Some("init") => true,
        Some("mount") => false,
        _ => return Some(64),
    };
    let descriptor = if args.len() == 6 {
        match args[5].to_str().and_then(|v| v.parse::<i32>().ok()).filter(|fd| *fd >= 3) {
            Some(fd) => Some(fd), None => return Some(64),
        }
    } else { None };
    Some(
        match run(args[2].clone().into(), args[3].clone().into(), initializing, descriptor) {
            Ok(()) => 0,
            // The caller retains the session if no durable backend result exists.
            Err(_) => 1,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_pre_mount_failure_requires_one_complete_receipt() {
        let unlock = b"{\"protocol\":1,\"status\":\"unlock-failed\"}\n";
        assert_eq!(managed_failure(unlock), Some(ManagedFailure::Unlock));
        assert_eq!(
            managed_failure(b"{\"protocol\":1,\"status\":\"prepare-failed\"}\n"),
            Some(ManagedFailure::Prepare)
        );
        assert_eq!(managed_failure(&unlock[..unlock.len() - 1]), None);
        assert_eq!(managed_failure(&unlock.repeat(2)), None);
        let mut mounted = b"{\"protocol\":1,\"status\":\"mounted\"}\n".to_vec();
        mounted.extend_from_slice(unlock);
        assert_eq!(managed_failure(&mounted), None);
    }

    #[cfg(target_os = "freebsd")]
    #[test]
    fn managed_close_requires_natural_zero_exit_and_independent_stdout_ack() {
        for (code, signal, closed_ack, accepted) in [
            (Some(0), None, true, true),
            (Some(0), None, false, false),
            (Some(143), None, true, false),
            (None, Some(libc::SIGTERM), true, false),
            (Some(1), None, true, false),
            (None, None, true, false),
        ] {
            let result = BackendResult { code, signal, closed_ack, managed_failure: None, diagnostic: String::new() };
            assert_eq!(managed_exit_accepted(&result), accepted);
            assert!(!managed_exit_accepted(&BackendResult {
                managed_failure: Some(ManagedFailure::Unlock),
                ..result
            }));
        }
    }
    #[test]
    fn mounted_ack_is_published_before_stdout_closes_and_only_after_a_complete_message() {
        let dir = crate::temporary_directory().unwrap().join(format!("lurker-supervisor-ready-{}", nonce()));
        secure_dir(&dir).unwrap();
        let (reader, mut writer) = std::os::unix::net::UnixStream::pair().unwrap();
        let destination = dir.clone();
        let collector = std::thread::spawn(move || collect(reader, Some(destination)));
        writer.write_all(b"{\"protocol\":1,\"status\":\"mounted\"}").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        assert!(read_record::<bool>(&dir, "backend-ready.json").unwrap().is_none());
        writer.write_all(b"\n").unwrap();
        let started = Instant::now();
        while read_record::<bool>(&dir, "backend-ready.json").unwrap() != Some(true) {
            assert!(started.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!collector.is_finished(), "Readiness must be visible while the daemon is alive");
        writer.write_all(b"{\"protocol\":1,\"status\":\"closed\"}\n").unwrap();
        drop(writer);
        let output = collector.join().unwrap();
        assert!(acknowledged(&output, "mounted"));
        assert!(acknowledged(&output, "closed"));
        for incomplete in [b"{\"protocol\":1,\"status\":\"mounted\"}".as_slice(),
                           b"{\"protocol\":1,\"status\":\"mounted\",\"extra\":true}\n"] {
            assert!(!acknowledged(incomplete, "mounted"));
        }
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn supervisor_resolves_a_symlinked_runtime_root_without_recreating_state() {
        let base = crate::temporary_directory().unwrap().join(format!("lurker-supervisor-alias-{}", nonce()));
        secure_dir(&base).unwrap();
        let real = base.join("real-runtime");
        secure_dir(&real).unwrap();
        let dir = real.join("session-test");
        secure_dir(&dir).unwrap();
        let alias = base.join("runtime-alias");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let session = Session {
            schema: SCHEMA,
            backend: VolumeType::Gocryptfs,
            source: base.join("vault"),
            source_identity: Identity { device: 1, inode: 2 },
            #[cfg(target_os = "dragonfly")]
            dragonfly: None,
            #[cfg(target_os = "openbsd")]
            openbsd_underlay: None,
            #[cfg(target_os = "freebsd")]
            boot_id: None,
            mountpoint: base.join("mount"),
            readonly: false,
            mount_identity: None,
            mounted_directory: None,
            process: None,
            supervisor: None,
            fence: None,
            #[cfg(target_os = "freebsd")]
            managed: None,
            #[cfg(target_os = "freebsd")]
            managed_underlay: None,
        };
        write_record(&dir, "session.json", &session).unwrap();
        let canonical = fs::canonicalize(&dir).unwrap();
        let found = session_for_directory(&alias, &canonical).unwrap();
        assert_eq!(found.source, session.source);
        fs::remove_dir_all(&dir).unwrap();
        assert!(session_for_directory(&alias, &canonical).is_err());
        assert!(!dir.exists());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn bounded_diagnostics_redact_complete_and_truncated_credentials() {
        assert_eq!(
            diagnostic(
                b"before secret-pass after secret-p".to_vec(),
                b"secret-pass"
            ),
            "before <redacted> after "
        );
        assert_eq!(
            diagnostic("密码 repeated 密码".as_bytes().to_vec(), "密码".as_bytes()),
            "<redacted> repeated <redacted>"
        );
        assert_eq!(
            diagnostic(vec![b'x'; OUTPUT_LIMIT], b"private").len(),
            DIAGNOSTIC_LIMIT
        );
        assert!(!diagnostic(b"\x1b[31merror\0".to_vec(), b"secret").contains('\x1b'));
    }

    #[test]
    fn freebsd_cryfs_warns_about_synced_changes_only_after_an_unclean_writable_close() {
        let dir = crate::temporary_fixture().unwrap();
        let missing = check_session_close(dir.path(), VolumeType::Cryfs, true).unwrap_err();
        assert!(missing.message.contains("Backend exit result is unavailable"));
        assert!(missing.message.contains("even after a successful sync"));
        let record = |code, signal| {
            write_record(
                dir.path(),
                "backend-result.json",
                &BackendResult {
                    code,
                    signal,
                    closed_ack: false,
                    managed_failure: None,
                    diagnostic: "private backend output".into(),
                },
            )
            .unwrap();
        };
        record(None, Some(libc::SIGKILL));
        let error = check_session_close(dir.path(), VolumeType::Cryfs, true).unwrap_err();
        assert_eq!(error.exit_code, 1);
        assert!(error.message.contains("signal Some(9)"));
        assert!(error.message.contains("even after a successful sync"));
        assert!(!error.message.contains("private backend output"));
        for other in [
            check_close(dir.path(), VolumeType::Cryfs),
            check_session_close(dir.path(), VolumeType::Cryfs, false),
            check_session_close(dir.path(), VolumeType::Gocryptfs, true),
        ] {
            let message = other.unwrap_err().message;
            assert!(message.contains("signal Some(9)"));
            assert!(!message.contains("successful sync"));
        }
        record(Some(0), None);
        check_session_close(dir.path(), VolumeType::Cryfs, true).unwrap();
    }

    #[test]
    fn missing_or_failed_exit_never_becomes_clean_close() {
        let dir = crate::temporary_directory().unwrap().join(format!("lurker-folder-supervisor-test-{}", nonce()));
        secure_dir(&dir).unwrap();
        assert!(check_close(&dir, VolumeType::Cryfs).is_err());
        write_record(
            &dir,
            "backend-result.json",
            &BackendResult {
                code: None,
                signal: Some(6),
                closed_ack: false,
                managed_failure: None,
                diagnostic: "storage failure".into(),
            },
        )
        .unwrap();
        assert!(check_close(&dir, VolumeType::Cryfs).is_err());
        write_record(
            &dir,
            "backend-result.json",
            &BackendResult {
                code: Some(143),
                signal: None,
                closed_ack: false,
                managed_failure: None,
                diagnostic: String::new(),
            },
        )
        .unwrap();
        assert!(check_close(&dir, VolumeType::Cryptomator).is_err());
        write_record(
            &dir,
            "backend-result.json",
            &BackendResult {
                code: Some(143),
                signal: None,
                closed_ack: true,
                managed_failure: None,
                diagnostic: String::new(),
            },
        )
        .unwrap();
        check_close(&dir, VolumeType::Cryptomator).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }
}
