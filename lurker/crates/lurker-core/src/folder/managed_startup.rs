//! FreeBSD Cryptomator serves LFMC1 before unlocking. A lost status reply
//! can race a normal credential rejection or a crash after a mount attempt.
use super::managed::{self, Lease, State};
use super::supervisor::{failed_before_mount, read_record, ManagedFailure};
use super::*;
use std::process::ExitStatus;

fn retained() -> AppError {
    AppError::new(
        "Cryptomator startup could not confirm resource release. Session retained for recovery.",
    )
}

fn original_directory(path: &Path, expected: &Identity) -> AppResult<bool> {
    let node = fs::symlink_metadata(path).map_err(|_| retained())?;
    Ok(node.is_dir() && node.dev() == expected.device && node.ino() == expected.inode)
}

pub(super) struct Startup<'a> {
    dir: &'a Path,
    journal: File,
    lease: &'a Lease,
    underlay: &'a Identity,
    saw_mount: bool,
}

impl<'a> Startup<'a> {
    pub(super) fn new(
        dir: &'a Path,
        lease: &'a Lease,
        underlay: Option<&'a Identity>,
    ) -> AppResult<Self> {
        let journal = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|_| retained())?;
        Ok(Self {
            dir,
            journal,
            lease,
            underlay: underlay.ok_or_else(retained)?,
            saw_mount: false,
        })
    }

    pub(super) fn ready(&mut self, process: Option<&Process>) -> AppResult<bool> {
        let Some(process) = process else {
            return Ok(false);
        };
        if !managed::endpoint_published(self.dir)? {
            return Ok(false);
        }
        match managed::request(self.dir, self.lease, process, managed::Command::Status) {
            // Keep polling the owned monitor inside the existing startup deadline.
            // An unreachable worker never authorizes readiness or cleanup.
            Ok(State::Starting) | Err(_) => Ok(false),
            Ok(State::Mounted) => {
                self.saw_mount = true;
                Ok(true)
            }
            Ok(State::Retained | State::Closing | State::Closed) => Err(AppError::new(
                "Cryptomator startup retained its resources. Explicitly close this source before retrying.",
            )),
        }
    }

    /// Called only after try_wait reaps the exact supervisor we spawned.
    pub(super) fn failed(
        self,
        session: &Session,
        monitor_pid: u32,
        status: ExitStatus,
        observe_mount: impl FnOnce() -> AppResult<Option<String>>,
    ) -> AppResult<()> {
        if !status.success()
            || self.saw_mount
            || session.mount_identity.is_some()
            || session.mounted_directory.is_some()
        {
            return Err(retained());
        }
        let failure = failed_before_mount(self.dir)?.ok_or_else(retained)?;
        let monitor = session.supervisor.as_ref().ok_or_else(retained)?;
        // Publication may have raced the last poll before the monitor exited.
        let worker =
            read_record::<Process>(self.dir, "backend-process.json")?.ok_or_else(retained)?;
        if monitor.pid != monitor_pid
            || monitor.pid == worker.pid
            || session
                .process
                .as_ref()
                .is_some_and(|known| known.pid != worker.pid || known.birth != worker.birth)
            || read_record::<bool>(self.dir, "backend-ready.json")?.is_some()
        {
            return Err(retained());
        }
        for process in [monitor, &worker] {
            if process.pid <= 1
                || process.birth.is_empty()
                || process_snapshot(process.pid)?.is_some()
            {
                return Err(retained());
            }
        }
        // FreeBSD NOWAIT can omit a busy mount. Independently require the
        // original underlying directory, still empty, and a stopped endpoint.
        if observe_mount()?.is_some()
            || !original_directory(&session.source, &session.source_identity)?
            || !original_directory(&session.mountpoint, self.underlay)?
            || fs::read_dir(&session.mountpoint)
                .map_err(|_| retained())?
                .next()
                .is_some()
            || !managed::endpoint_refused(self.dir)?
        {
            return Err(retained());
        }
        self.retire(session)?;
        Err(AppError::new(match failure {
            ManagedFailure::Unlock => {
                "Cryptomator could not unlock the vault. Check the passphrase and vault files."
            }
            ManagedFailure::Prepare => "Cryptomator could not prepare its mount provider.",
        }))
    }

    fn retire(&self, session: &Session) -> AppResult<()> {
        const FILES: [&str; 4] = [
            "control.sock",
            "backend-process.json",
            "backend-result.json",
            "session.json",
        ];
        let held = self.journal.metadata().map_err(|_| retained())?;
        let expected = Identity {
            device: held.dev(),
            inode: held.ino(),
        };
        if !original_directory(self.dir, &expected)?
            || read_record::<serde_json::Value>(self.dir, "session.json")?
                != Some(serde_json::to_value(session).map_err(|_| retained())?)
        {
            return Err(retained());
        }
        let mut count = 0;
        for entry in fs::read_dir(self.dir).map_err(|_| retained())? {
            let name = entry.map_err(|_| retained())?.file_name();
            if !name.to_str().is_some_and(|name| FILES.contains(&name)) {
                return Err(retained());
            }
            count += 1;
        }
        if count != FILES.len() {
            return Err(retained());
        }
        // Remove only known entries through the original directory descriptor.
        for name in FILES {
            rustix::fs::unlinkat(&self.journal, name, rustix::fs::AtFlags::empty())
                .map_err(|e| AppError::io("Cannot remove failed startup record", e.into()))?;
        }
        if !original_directory(self.dir, &expected)? {
            return Err(retained());
        }
        fs::remove_dir(self.dir).map_err(|e| AppError::io("Cannot retire failed startup", e))?;
        sync_dir(self.dir.parent().ok_or_else(retained)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::os::unix::process::ExitStatusExt;

    fn child(exit: u8) -> (Child, Process) {
        let child = Command::new("/bin/sh")
            .args(["-c", &format!("read line; exit {exit}")])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let process = process_snapshot(child.id()).unwrap().unwrap();
        (child, process)
    }

    fn bind(dir: &Path) -> UnixListener {
        let path = dir.join("control.sock");
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        listener
    }

    struct Fixture {
        _root: tempfile::TempDir,
        dir: PathBuf,
        session: Session,
        underlay: Identity,
        lease: Lease,
        worker: Child,
        monitor: Child,
    }

    impl Fixture {
        fn new() -> Self {
            let root = crate::temporary_fixture().unwrap();
            let dir = root.path().join("session-test");
            secure_dir(&dir).unwrap();
            drop(bind(&dir));
            let (worker, process) = child(1);
            let (monitor, supervisor) = child(0);
            let mut session = super::super::tests::snapshot_record();
            session.backend = VolumeType::Cryptomator;
            session.source = root.path().join("vault");
            session.mountpoint = root.path().join("point");
            secure_dir(&session.source).unwrap();
            secure_dir(&session.mountpoint).unwrap();
            session.source_identity = Identity::read(&session.source).unwrap();
            let underlay = Identity::read(&session.mountpoint).unwrap();
            let lease = Lease::new().unwrap();
            #[cfg(target_os = "freebsd")]
            {
                session.schema = MANAGED_SCHEMA;
                session.managed_underlay = Some(underlay.clone());
                session.managed = Some(lease.clone());
            }
            supervisor::write_record(&dir, "backend-process.json", &process).unwrap();
            session.process = Some(process);
            session.supervisor = Some(supervisor);
            save(&dir, &session).unwrap();
            Self {
                _root: root,
                dir,
                session,
                underlay,
                lease,
                worker,
                monitor,
            }
        }

        fn publish_result(dir: &Path) {
            supervisor::write_record(
                dir,
                "backend-result.json",
                &json!({
                    "code": 1, "signal": null, "closed_ack": false, "managed_failure": "unlock",
                    "diagnostic": "never expose this"
                }),
            )
            .unwrap();
        }

        fn start(&self) -> Startup<'_> {
            Startup::new(&self.dir, &self.lease, Some(&self.underlay)).unwrap()
        }
    }

    #[test]
    fn lost_control_before_or_after_monitor_exit_retires_only_the_rejected_startup() {
        for before_exit in [true, false] {
            let mut fixture = Fixture::new();
            let mut start =
                Startup::new(&fixture.dir, &fixture.lease, Some(&fixture.underlay)).unwrap();
            if before_exit {
                assert!(!start.ready(fixture.session.process.as_ref()).unwrap());
                assert!(fixture.worker.try_wait().unwrap().is_none());
                assert!(fixture.monitor.try_wait().unwrap().is_none());
                assert!(fixture.dir.exists());
            } else {
                // The worker record arrived after the last pre-exit poll.
                fixture.session.process = None;
                save(&fixture.dir, &fixture.session).unwrap();
            }
            assert_eq!(fixture.worker.wait().unwrap().code(), Some(1));
            Fixture::publish_result(&fixture.dir);
            let status = fixture.monitor.wait().unwrap();
            assert!(!start.ready(fixture.session.process.as_ref()).unwrap());
            let error = start
                .failed(&fixture.session, fixture.monitor.id(), status, || Ok(None))
                .unwrap_err();
            assert!(error.message.contains("passphrase"));
            assert!(!error.message.contains("never expose this"));
            assert!(!error.message.contains(fixture.lease.bootstrap_token()));
            assert!(!fixture.dir.exists());
            assert!(fixture.session.mountpoint.is_dir() && fixture.session.source.is_dir());
        }
    }

    #[test]
    fn live_worker_or_unexpected_journal_contents_prevent_cleanup() {
        let mut f = Fixture::new();
        let status = f.monitor.wait().unwrap();
        // Even a stale result claiming a failed unlock cannot override a live PID.
        Fixture::publish_result(&f.dir);
        let refused = |f: &Fixture| {
            assert!(f
                .start()
                .failed(&f.session, f.monitor.id(), status, || Ok(None))
                .is_err());
            assert!(f.dir.join("session.json").is_file());
        };
        refused(&f);
        assert_eq!(f.worker.wait().unwrap().code(), Some(1));
        fs::write(f.dir.join("unexpected"), "preserve").unwrap();
        refused(&f);
        assert!(f.dir.join("unexpected").is_file());
    }

    #[test]
    fn lost_control_is_insufficient_with_live_process_or_uncertain_exit_or_mount() {
        let mut f = Fixture::new();
        let pid = f.monitor.id();
        let success = ExitStatus::from_raw(0);
        let check = |f: &Fixture, status, mount| {
            assert!(f.start().failed(&f.session, pid, status, || mount).is_err());
            assert!(f.dir.join("session.json").is_file());
        };
        assert_eq!(f.worker.wait().unwrap().code(), Some(1));
        Fixture::publish_result(&f.dir);
        check(&f, success, Ok(None)); // monitor still live
        let status = f.monitor.wait().unwrap();
        check(&f, ExitStatus::from_raw(1 << 8), Ok(None));
        check(&f, status, Err(retained()));
        check(&f, status, Ok(Some("busy".into())));
        fs::write(f.session.mountpoint.join("data"), "preserve").unwrap();
        check(&f, status, Ok(None));
        fs::remove_file(f.session.mountpoint.join("data")).unwrap();
        for path in [&f.session.source, &f.session.mountpoint] {
            let original = path.with_extension("original");
            fs::rename(path, &original).unwrap();
            secure_dir(path).unwrap();
            check(&f, status, Ok(None));
            fs::remove_dir(path).unwrap();
            fs::rename(original, path).unwrap();
        }
        fs::remove_file(f.dir.join("control.sock")).unwrap();
        let replacement = bind(&f.dir);
        check(&f, status, Ok(None));
        drop(replacement);
        let path = f.dir.join("backend-result.json");
        let receipt: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        for (field, value) in [
            ("managed_failure", json!(null)),
            ("code", json!(0)),
            ("signal", json!(9)),
            ("closed_ack", json!(true)),
        ] {
            let mut invalid = receipt.clone();
            invalid[field] = value;
            supervisor::write_record(&f.dir, "backend-result.json", &invalid).unwrap();
            check(&f, status, Ok(None));
        }
        supervisor::write_record(&f.dir, "backend-result.json", &receipt).unwrap();
        supervisor::write_record(&f.dir, "backend-ready.json", &true).unwrap();
        check(&f, status, Ok(None));
        fs::remove_file(f.dir.join("backend-ready.json")).unwrap();
        f.session.process.as_mut().unwrap().birth.push('x');
        save(&f.dir, &f.session).unwrap();
        check(&f, status, Ok(None));
    }
}
