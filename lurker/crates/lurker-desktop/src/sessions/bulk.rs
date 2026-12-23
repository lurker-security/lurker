//! Close only the observed, tracked sessions. A draft or a path edited in
//! the UI must never select an object for either close-all operation.
use super::{inventory, operate};
use lurker_core::{
    ActiveVolume, CommandAction, SessionCommand, SessionOperation, UnmountCommand, VolumeType,
};

fn forced(v: &ActiveVolume, current: &[ActiveVolume]) -> Result<UnmountCommand, String> {
    SessionCommand {
        session: v.clone(),
        operation: SessionOperation::Close,
    }
    .validate()
    .map_err(|e| e.message)?;
    if !current.contains(v) {
        return Err("Session changed before close.".into());
    }
    // Use the same addressing as SessionOperation::Close. In particular a
    // tagged cryptsetup mapping may not have its source's default name.
    let backend = v.backend.as_deref();
    let target =
        if cfg!(target_os = "linux") && backend.is_some_and(|b| b.starts_with("cryptsetup")) {
            v.mapper_path.clone()
        } else {
            v.source().to_owned()
        };
    let volume_type = v.directory_method().unwrap_or(match backend {
        Some("diskutil") => VolumeType::Apfs,
        Some("hdiutil") => VolumeType::Apple,
        Some("veracrypt-macfuse") => VolumeType::Veracrypt,
        _ => VolumeType::Auto,
    });
    Ok(UnmountCommand {
        target,
        volume_type,
        privilege_mode: v.privilege_mode,
        scope: Default::default(),
        assert_file_vault: false,
        force: true,
        tag: None,
    })
}

fn close(v: &ActiveVolume, force: bool) -> Result<(), String> {
    if !force {
        // The helper rechecks the identity and never escalates a busy close.
        return operate(v.clone(), SessionOperation::Close);
    }
    let request = forced(v, &inventory()?)?;
    crate::storage(CommandAction::Unmount(request))
        .map(|_| ())
        .map_err(|e| e.message)
}

fn inside(inner: &ActiveVolume, outer: &ActiveVolume) -> bool {
    inner != outer
        && outer.mountpoint.as_ref().is_some_and(|point| {
            inner.source().starts_with(point)
                || inner
                    .mountpoint
                    .as_ref()
                    .is_some_and(|p| p.starts_with(point))
        })
}

fn dispatch(
    live: &[ActiveVolume],
    force: bool,
    attempt: impl Fn(&ActiveVolume, bool) -> Result<(), String> + Sync,
) -> Result<(), String> {
    let mut pending: Vec<_> = live.iter().collect();
    let mut failures = vec![];
    while !pending.is_empty() {
        // Children can have their encrypted source *or* plaintext view
        // under another mount. Start there before closing the parent.
        let mut batch: Vec<_> = pending
            .iter()
            .copied()
            .filter(|outer| !pending.iter().any(|inner| inside(inner, outer)))
            .take(if force { 4 } else { 1 })
            .collect();
        if batch.is_empty() {
            batch.push(pending[0]);
        }
        pending.retain(|v| !batch.contains(v));
        let run = |v: &ActiveVolume| {
            attempt(v, force).map_err(|e| format!("{} — {e}", v.source().display()))
        };
        if batch.len() == 1 {
            if let Err(e) = run(batch[0]) {
                failures.push(e);
            }
        } else {
            // A blocked dismount must not delay starting independent ones.
            std::thread::scope(|scope| {
                let jobs: Vec<_> = batch
                    .into_iter()
                    .map(|v| scope.spawn(move || run(v)))
                    .collect();
                for job in jobs {
                    if let Err(e) = job
                        .join()
                        .unwrap_or_else(|_| Err("Close worker stopped.".into()))
                    {
                        failures.push(e);
                    }
                }
            });
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

pub fn run(rows: &[ActiveVolume], force: bool) -> Result<(), String> {
    dispatch(rows, force, close)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn sample(source: &str, point: &str) -> ActiveVolume {
        serde_json::from_value(serde_json::json!({
            "source_path":source, "mountpoint":point, "backend":"cryptsetup",
            "mapper_name":"lurker_example", "mapper_path":"/example/mapping",
            "privilege_mode":"privileged","method":"luks2"
        }))
        .unwrap()
    }

    #[test]
    fn bulk_close_keeps_modes_separate_and_attempts_every_row() {
        let outer = sample("/outer", "/view");
        let mut child = sample("/view/sub", "/inner");
        child.backend = Some("gocryptfs".into());
        child.method = "gocryptfs".into();
        child.privilege_mode = lurker_core::PrivilegeMode::Unprivileged;
        let mut other = sample("/other", "/other-view");
        other.mountpoint = None;
        other.suspended = true;
        let live = [outer.clone(), child.clone(), other.clone()];
        assert!(forced(&other, &live[..2]).is_err());
        let file = forced(&outer, &live).unwrap();
        assert!(file.force);
        assert_eq!(
            file.target,
            if cfg!(target_os = "linux") {
                outer.mapper_path
            } else {
                outer.source().into()
            }
        );
        let folder = forced(&child, &live).unwrap();
        assert_eq!(folder.volume_type, VolumeType::Gocryptfs);
        assert_eq!(folder.privilege_mode, child.privilege_mode);
        assert_eq!(folder.target, child.source());

        for force in [false, true] {
            let calls = Mutex::new(vec![]);
            let result = dispatch(&live, force, |v, requested| {
                assert_eq!(requested, force);
                calls.lock().unwrap().push(v.source().to_owned());
                if v == &child {
                    Err("busy".into())
                } else {
                    Ok(())
                }
            });
            assert_eq!(result.unwrap_err(), "/view/sub — busy");
            let seen = calls.into_inner().unwrap();
            assert_eq!(seen.len(), 3);
            assert!(
                seen.iter().position(|p| p == child.source())
                    < seen.iter().position(|p| p == live[0].source())
            );
            assert!(seen.iter().any(|p| p == other.source()));
        }
    }
}
