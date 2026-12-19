//! Keep the creator's output pinned across filesystem initialization and
//! acquire the writer lock again only after the crypto worker has released it.
use super::*;
use std::os::unix::fs::PermissionsExt;
use std::thread;
use std::time::{Duration, Instant};

pub(crate) struct Staged {
    pub(crate) file: File,
    length: u64,
}

impl Staged {
    pub(crate) fn from_creator(path: &Path, file: Option<File>, mib: u64) -> AppResult<Self> {
        use rustix::fs::{openat2, Mode, OFlags, ResolveFlags, CWD};
        let length = mib
            .checked_mul(1024 * 1024)
            .ok_or_else(|| AppError::new("Invalid size."))?;
        let file = match file {
            Some(formatted) => formatted,
            None => {
                // The private VeraCrypt creator creates its own output. Inspect
                // its type without opening a possible pipe or device for I/O.
                let pin = File::from(
                    openat2(
                        CWD,
                        path,
                        OFlags::PATH | OFlags::CLOEXEC,
                        Mode::empty(),
                        ResolveFlags::NO_SYMLINKS,
                    )
                    .map_err(|e| AppError::io("Pin new VeraCrypt file", e.into()))?,
                );
                verify_path_identity(&pin, path)?;
                File::open(format!("/proc/self/fd/{}", pin.as_raw_fd()))
                    .map_err(|e| AppError::io("Open pinned VeraCrypt file", e))?
            }
        };
        let staged = Self { file, length };
        staged.verify(path, None)?;
        staged
            .file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| AppError::io("Protect new container", e))?;
        Ok(staged)
    }

    pub(crate) fn verify(&self, path: &Path, session_id: Option<(u64, u64)>) -> AppResult<()> {
        verify_path_identity(&self.file, path)?;
        let m = self
            .file
            .metadata()
            .map_err(|e| AppError::io("Inspect new container", e))?;
        if m.uid() != crate::effective_uid()
            || m.nlink() != 1
            || m.len() != self.length
            || session_id.is_some_and(|id| id != (m.dev(), m.ino()) || m.mode() & 0o7777 != 0o600)
        {
            return Err(AppError::new("New container changed before publication."));
        }
        Ok(())
    }

    pub(crate) fn prepare_publication(
        &self,
        path: &Path,
        session_id: (u64, u64),
        timeout: Duration,
    ) -> AppResult<()> {
        let deadline = Instant::now() + timeout;
        loop {
            // SAFETY: the descriptor stays open through publication and directory sync.
            if unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(AppError::io("Lock new container for publication", error));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(AppError::new("New container is still in use."));
            }
            thread::sleep(remaining.min(Duration::from_millis(25)));
        }
        self.file
            .sync_all()
            .map_err(|e| AppError::io("Sync new container", e))?;
        self.verify(path, Some(session_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn detached_crypto_worker_must_release_the_original_before_publication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("container.hc");
        let file = File::create_new(&path).unwrap();
        file.set_len(1024 * 1024).unwrap();
        let m = file.metadata().unwrap();
        let id = (m.dev(), m.ino());
        drop(file);
        let staged = Staged::from_creator(&path, None, 1).unwrap();
        let worker = crate::linux_source::lock_file_source(&path).unwrap();
        assert!(staged
            .prepare_publication(&path, id, Duration::from_millis(10))
            .is_err());
        let finishing = thread::spawn(move || {
            thread::sleep(Duration::from_millis(75));
            drop(worker);
        });
        staged
            .prepare_publication(&path, id, Duration::from_secs(5))
            .unwrap();
        finishing.join().unwrap();
        assert!(crate::linux_source::lock_file_source(&path).is_err());
        drop(staged);
        assert!(crate::linux_source::lock_file_source(&path).is_ok());
    }

    #[test]
    fn only_a_closed_private_original_can_be_published() {
        let root = std::env::temp_dir().join(format!("lurker-stage-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join("container");
        let alias = root.join("alias");
        let file = File::create_new(&path).unwrap();
        file.set_len(1024 * 1024).unwrap();
        let m = file.metadata().unwrap();
        let id = (m.dev(), m.ino());
        let staged = Staged::from_creator(&path, Some(file), 1).unwrap();
        let worker = crate::linux_source::lock_file_source(&path).unwrap();
        assert!(staged.prepare_publication(&path, id, Duration::ZERO).is_err());
        drop(worker);
        assert!(staged.verify(&path, Some((id.0, 0))).is_err());
        fs::hard_link(&path, &alias).unwrap();
        assert!(staged.prepare_publication(&path, id, Duration::ZERO).is_err());
        fs::remove_file(&alias).unwrap();
        staged.prepare_publication(&path, id, Duration::ZERO).unwrap();
        assert!(crate::linux_source::lock_file_source(&path).is_err());
        fs::rename(&path, &alias).unwrap();
        std::os::unix::fs::symlink(&alias, &path).unwrap();
        assert!(Staged::from_creator(&path, None, 1).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"substitution").unwrap();
        assert!(staged.prepare_publication(&path, id, Duration::ZERO).is_err());
        assert!(Staged::from_creator(&path, None, 1).is_err());
        assert!(Staged::from_creator(&alias, None, 1).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }
}
