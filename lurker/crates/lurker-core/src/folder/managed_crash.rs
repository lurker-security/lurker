//! FreeBSD Cryptomator recovery when the JVM cannot perform managed close.
//! The cached table is positive ownership evidence. An omitted NOWAIT row
//! cannot authorize either a pathname unmount or journal removal.
use super::{discard_session, supervisor, AppError, AppResult, Identity, Process, Session};
use serde::Deserialize;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn retained() -> AppError {
    AppError::new("Cannot verify the stopped Cryptomator session or its mount. Session retained.")
}

// The exact wire format of bsd::folder_mount_identity on FreeBSD.
#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Mount {
    fsid: [u8; 8],
    source: String,
    target: String,
    filesystem: String,
}

impl Mount {
    fn recorded(session: &Session, underlay: &Identity) -> AppResult<Self> {
        let record = session
            .mount_identity
            .as_deref()
            .and_then(|v| v.strip_prefix("freebsd-fsid:"))
            .ok_or_else(retained)?;
        let mount: Self = serde_json::from_str(record).map_err(|_| retained())?;
        let nonce = mount
            .source
            .strip_prefix("lurker-cryptomator-")
            .ok_or_else(retained)?;
        if mount.fsid == [0; 8]
            || mount.filesystem != "fusefs"
            || session.mountpoint.to_str() != Some(mount.target.as_str())
            || !session.mountpoint.is_absolute()
            || session.readonly
            || nonce.len() != 32
            || !nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || session.mounted_directory.as_ref().ok_or_else(retained)? == underlay
        {
            return Err(retained());
        }
        Ok(mount)
    }

    fn present(&self, rows: Vec<CachedMount>) -> AppResult<bool> {
        let mut found = false;
        for row in rows {
            let other = row.mount;
            if other.fsid == self.fsid || other.source == self.source || other.target == self.target
            {
                if found || other != *self || row.owner != crate::effective_uid() || row.readonly {
                    return Err(retained());
                }
                found = true;
            }
        }
        Ok(found)
    }

    // FreeBSD's MNT_BYFSID accepts two signed, native-endian int32 words.
    fn selector(&self) -> String {
        let first = i32::from_ne_bytes(self.fsid[..4].try_into().unwrap());
        let second = i32::from_ne_bytes(self.fsid[4..].try_into().unwrap());
        format!("FSID:{first}:{second}")
    }
}

struct CachedMount {
    mount: Mount,
    owner: u32,
    readonly: bool,
}

#[cfg(target_os = "freebsd")]
fn cached_mounts() -> AppResult<Vec<CachedMount>> {
    fn text(field: &[libc::c_char]) -> AppResult<String> {
        let end = field.iter().position(|&b| b == 0).ok_or_else(retained)?;
        String::from_utf8(field[..end].iter().map(|&b| b as u8).collect()).map_err(|_| retained())
    }
    // Use a private bounded buffer. MNT_WAIT and stat of a disconnected
    // FUSE root can both block. A changing or incomplete table is a refusal.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if !(1..=8192).contains(&count) {
        return Err(retained());
    }
    let mut rows: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; count as usize + 1];
    let bytes = std::mem::size_of_val(rows.as_slice());
    let actual = unsafe { libc::getfsstat(rows.as_mut_ptr(), bytes as _, libc::MNT_NOWAIT) };
    if actual != count {
        return Err(retained());
    }
    rows[..count as usize]
        .iter()
        .map(|row| {
            Ok(CachedMount {
                mount: Mount {
                    // SAFETY: FreeBSD fsid_t consists of two contiguous i32 values.
                    fsid: unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(row.f_fsid) },
                    source: text(&row.f_mntfromname)?,
                    target: text(&row.f_mntonname)?,
                    filesystem: text(&row.f_fstypename)?,
                },
                owner: row.f_owner,
                readonly: row.f_flags & libc::MNT_RDONLY as u64 != 0,
            })
        })
        .collect()
}

#[cfg(target_os = "freebsd")]
fn release(selector: &str) -> AppResult<()> {
    let fsid = std::ffi::CString::new(selector).map_err(|_| retained())?;
    // SAFETY: the argument lives through the call and contains only the
    // verified numeric FSID. No force, pathname or privileged fallback.
    if unsafe { libc::unmount(fsid.as_ptr(), libc::MNT_BYFSID) } != 0 {
        return Err(AppError::io(
            "Cannot unmount the stopped Cryptomator filesystem. Session retained",
            std::io::Error::last_os_error(),
        ));
    }
    Ok(())
}

fn verify_directory(path: &Path, original: &Identity) -> AppResult<()> {
    let node = fs::symlink_metadata(path).map_err(|_| retained())?;
    if !node.is_dir() || (node.dev(), node.ino()) != (original.device, original.inode) {
        return Err(retained());
    }
    Ok(())
}

fn valid_process(p: &Process) -> bool {
    (2..=i32::MAX as u32).contains(&p.pid)
        && p.birth.split_once(':').is_some_and(|(sec, us)| {
            sec.parse::<i64>().is_ok_and(|v| v > 0)
                && us.parse::<u32>().is_ok_and(|v| v < 1_000_000)
        })
}

fn recover(
    dir: &Path,
    session: &Session,
    underlay: &Identity,
    probe: impl Fn(u32) -> AppResult<Option<Process>>,
    mut snapshot: impl FnMut() -> AppResult<Vec<CachedMount>>,
    unmount: impl FnOnce(&str) -> AppResult<()>,
) -> AppResult<()> {
    let mount = Mount::recorded(session, underlay)?;
    let worker = session.process.as_ref().ok_or_else(retained)?;
    let monitor = session.supervisor.as_ref().ok_or_else(retained)?;
    let published =
        supervisor::read_record::<Process>(dir, "backend-process.json")?.ok_or_else(retained)?;
    if worker.pid == monitor.pid
        || !valid_process(worker)
        || !valid_process(monitor)
        || (published.pid, &published.birth) != (worker.pid, &worker.birth)
        || supervisor::read_record::<bool>(dir, "backend-ready.json")? != Some(true)
    {
        return Err(retained());
    }
    let failure = supervisor::read_record::<supervisor::BackendResult>(dir, "backend-result.json")?
        .and_then(|result| result.confirmed_crash())
        .ok_or_else(retained)?;
    let journal = Identity::read(dir)?;
    let original = serde_json::to_value(session).map_err(|_| retained())?;
    let verify = || {
        // Refuse a reused PID too. No live task is signalled or contacted.
        if probe(worker.pid)?.is_some() || probe(monitor.pid)?.is_some() {
            return Err(retained());
        }
        verify_directory(dir, &journal)?;
        if supervisor::read_record::<serde_json::Value>(dir, "session.json")?.as_ref()
            != Some(&original)
        {
            return Err(retained());
        }
        verify_directory(&session.source, &session.source_identity)
    };
    verify()?;
    if !mount.present(snapshot()?)? {
        return Err(retained());
    }
    unmount(&mount.selector())?;
    if mount.present(snapshot()?)? {
        return Err(retained());
    }
    verify_directory(&session.mountpoint, underlay)?;
    verify()?;
    discard_session(dir.parent().ok_or_else(retained)?, dir)?;
    Err(AppError::new(format!(
        "{failure} The stopped Cryptomator mount was removed. Verify the saved data."
    )))
}

#[cfg(target_os = "freebsd")]
pub(super) fn close(dir: &Path, session: &Session) -> AppResult<()> {
    use std::time::{Duration, Instant};
    if session.boot_id.is_none() || session.boot_id != super::freebsd_boot_id()? {
        return Err(retained());
    }
    let underlay = session.managed_underlay.as_ref().ok_or_else(retained)?;
    let monitor = session.supervisor.as_ref().ok_or_else(retained)?;
    // SIGKILL can be observed before the supervisor has synced its result.
    let start = Instant::now();
    while super::alive(monitor)? {
        if start.elapsed() > Duration::from_secs(15) {
            return Err(retained());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    recover(
        dir,
        session,
        underlay,
        super::process_snapshot,
        cached_mounts,
        release,
    )
}

#[cfg(test)]
mod tests;
