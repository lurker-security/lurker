//! Disposable, login-user records. Only live backend observations reach callers.
use crate::{paths, ActiveVolume, AppError, AppResult, PrivilegeMode};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    source: PathBuf,
    mapping: PathBuf,
    name: String,
    owner: PrivilegeMode,
}

impl Record {
    fn matches(&self, row: &ActiveVolume) -> bool {
        self.source == row.source()
            && self.mapping == row.mapper_path
            && self.name == row.mapper_name
            && self.owner == row.privilege_mode
    }
}

fn read(dir: &Path) -> Option<Record> {
    if !paths::private(dir) {
        return None;
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("record"))
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != crate::effective_uid() || meta.mode() & 0o077 != 0 {
        return None;
    }
    serde_json::from_reader(file.take(65536)).ok()
}

fn records(root: &Path) -> Vec<(PathBuf, Record)> {
    let Ok(entries) = fs::read_dir(root) else {
        return vec![];
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            read(&path).map(|record| (path, record))
        })
        .collect()
}

fn remove(dir: &Path) {
    let _ = fs::remove_file(dir.join("record"));
    let _ = fs::remove_dir(dir);
}

fn save(root: &Path, row: &ActiveVolume) -> io::Result<()> {
    let record = Record {
        source: row.source().to_owned(),
        mapping: row.mapper_path.clone(),
        name: row.mapper_name.clone(),
        owner: row.privilege_mode,
    };
    let name = record
        .source
        .file_name()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let mut staged = tempfile::NamedTempFile::new_in(root)?;
    serde_json::to_writer(&mut staged, &record)?;
    for suffix in 0.. {
        let mut entry = name.to_owned();
        if suffix > 0 {
            entry.push(format!("-{suffix}"));
        }
        let dir = root.join(entry);
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {
                if let Err(error) = staged.persist(dir.join("record")) {
                    let _ = fs::remove_dir(dir);
                    return Err(error.error);
                }
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                if read(&dir).is_some_and(|r| r.matches(row)) {
                    return Ok(());
                }
            }
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

fn reconcile(
    records: Vec<(PathBuf, Record)>,
    live: &[ActiveVolume],
    scope: Option<PrivilegeMode>,
) -> Vec<ActiveVolume> {
    let mut rows = Vec::new();
    for (dir, record) in records {
        if scope.is_some_and(|mode| mode != record.owner) {
            continue;
        }
        if let Some(row) = live.iter().find(|v| record.matches(v)) {
            if (row.directory_method().is_none() || row.mountpoint.is_some()) && !rows.contains(row)
            {
                rows.push(row.clone());
            }
        } else if !live.iter().any(|v| {
            v.mapper_path == record.mapping
                && (v.source_path.is_none() || v.privilege_mode == PrivilegeMode::Unknown)
        }) {
            remove(&dir);
        }
    }
    rows.sort_by(|a, b| a.source().cmp(b.source()));
    rows
}

pub fn sessions(
    native: impl FnOnce() -> AppResult<Vec<ActiveVolume>>,
) -> AppResult<Vec<ActiveVolume>> {
    let Ok(root) = paths::tracking(false) else {
        return Ok(vec![]);
    };
    let saved = records(&root);
    if saved.is_empty() {
        return Ok(vec![]);
    }
    let selected: Vec<_> = saved
        .iter()
        .flat_map(|(_, r)| [r.mapping.clone(), r.source.clone()])
        .collect();
    let mut live = crate::selected_volumes(&selected)?;
    if cfg!(not(any(target_os = "linux", target_os = "macos")))
        && crate::effective_uid() != 0
        && saved
            .iter()
            .any(|(_, r)| r.owner == PrivilegeMode::Privileged)
    {
        live.extend(native()?);
    }
    Ok(reconcile(saved, &live, None))
}

/// Read the caller's selection before the BSD helper requests authorization.
pub fn native_sources() -> Vec<PathBuf> {
    let Ok(root) = paths::tracking(false) else {
        return vec![];
    };
    records(&root)
        .into_iter()
        .filter(|(_, r)| r.owner == PrivilegeMode::Privileged)
        .map(|(_, r)| r.source)
        .collect()
}

pub(crate) fn source_row(source: &Path) -> Option<ActiveVolume> {
    let path = source.canonicalize().unwrap_or_else(|_| source.to_owned());
    let mut rows = crate::list_active_volumes()
        .ok()?
        .into_iter()
        .filter(|row| row.source() == path);
    rows.next().filter(|_| rows.next().is_none())
}

// The authorized process reports the outcome. Only its login-user parent
// touches the optional records.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum SessionUpdate {
    Opened(ActiveVolume),
    Closed(Vec<ActiveVolume>, Option<PrivilegeMode>),
}

impl SessionUpdate {
    pub fn apply(&self) {
        match self {
            Self::Opened(row) => {
                if let Ok(root) = paths::tracking(true) {
                    let _ = save(&root, row);
                }
            }
            Self::Closed(live, scope) => {
                if let Ok(root) = paths::tracking(false) {
                    reconcile(records(&root), live, *scope);
                }
            }
        }
    }

    // Tracking is optional. A failed privilege drop must not change the
    // result of an operation that already finished.
    pub fn finish_cli(self) {
        if use_cli_account().is_ok() {
            self.apply();
        }
    }
}

// Only the single-command CLI can permanently drop process privileges.
// Desktop applies updates in its login process.
fn use_cli_account() -> AppResult<()> {
    if crate::effective_uid() == 0 {
        let owner = crate::new_filesystem::invoking_owner()?;
        if owner.uid != 0
            && unsafe {
                libc::setgroups(0, std::ptr::null()) != 0
                    || libc::setgid(owner.gid) != 0
                    || libc::setuid(owner.uid) != 0
            }
        {
            return Err(AppError::io(
                "Select session owner",
                io::Error::last_os_error(),
            ));
        }
    }
    Ok(())
}

/// Read the same list for an ordinary command and one launched via sudo or doas.
/// This permanently releases administrator privileges for the rest of the command.
pub fn cli_sessions(
    native: impl FnOnce() -> AppResult<Vec<ActiveVolume>>,
) -> AppResult<Vec<ActiveVolume>> {
    use_cli_account()?;
    sessions(native)
}

pub(crate) fn after_close() -> Option<SessionUpdate> {
    let scope = if crate::effective_uid() == 0 {
        Some(PrivilegeMode::Privileged)
    } else if cfg!(any(target_os = "linux", target_os = "macos")) {
        None
    } else {
        Some(PrivilegeMode::Unprivileged)
    };
    crate::list_active_volumes()
        .ok()
        .map(|live| SessionUpdate::Closed(live, scope))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(source: &str) -> ActiveVolume {
        serde_json::from_value(serde_json::json!({"source_path":source,"mapper_path":format!("{source}-raw"),"mapper_name":"vault","privilege_mode":"unprivileged","backend":"lurker-luks"})).unwrap()
    }
    #[test]
    fn only_saved_rows_follow_live_mounts_and_deletions() {
        let root = crate::temporary_fixture().unwrap();
        let path = root.path();
        let mut live = vec![row("/one/vault"), row("/two/vault"), row("/external")];
        save(path, &live[0]).unwrap();
        save(path, &live[1]).unwrap();
        assert!(paths::private(&path.join("vault")));
        assert_eq!(
            fs::metadata(path.join("vault-1/record")).unwrap().mode() & 0o777,
            0o600
        );
        let list = |rows: &[ActiveVolume]| reconcile(records(path), rows, None);
        assert_eq!(list(&live), live[..2]);
        live[0].mountpoint = Some("/view".into());
        assert_eq!(list(&live)[0].state(), "Mounted");
        remove(&path.join("vault"));
        live[0].mountpoint = None;
        assert_eq!(list(&live), live[1..2]);
        assert!(list(&live[..1]).is_empty());
        assert!(!path.join("vault-1").exists());
        save(path, &live[0]).unwrap();
        fs::write(path.join("vault/record"), b"broken").unwrap();
        assert!(list(&live).is_empty());
    }
}
