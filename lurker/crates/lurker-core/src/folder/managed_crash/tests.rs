use super::*;
use serde_json::json;
use std::path::PathBuf;

struct Fixture {
    _root: tempfile::TempDir,
    dir: PathBuf,
    session: Session,
    underlay: Identity,
    hidden: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = crate::temporary_fixture().unwrap();
        let dir = root.path().join("session-55-1234");
        let source = root.path().join("source");
        let mountpoint = root.path().join("mount");
        // The target is inaccessible until our fake FSID unmount succeeds.
        let hidden = root.path().join("underlay");
        for path in [&dir, &source, &hidden] {
            fs::create_dir(path).unwrap();
        }
        let underlay = Identity::read(&hidden).unwrap();
        let worker = json!({"pid": 41, "birth": "1234:123"});
        let mount = json!({
            "fsid": [241,255,0,237,237,0,0,0], "target": mountpoint,
            "source": "lurker-cryptomator-0123456789abcdef0123456789abcdef", "filesystem": "fusefs"
        });
        let session: Session = serde_json::from_value(json!({
            "schema": 2, "backend": "cryptomator", "readonly": false,
            "source": source, "source_identity": Identity::read(&source).unwrap(),
            "mountpoint": mountpoint, "mount_identity": format!("freebsd-fsid:{mount}"),
            "managed_underlay": underlay, "mounted_directory": {"device": 2, "inode": 1},
            "process": worker, "supervisor": {"pid": 40, "birth": "1234:120"}
        }))
        .unwrap();
        supervisor::write_record(&dir, "session.json", &session).unwrap();
        supervisor::write_record(&dir, "backend-ready.json", &true).unwrap();
        supervisor::write_record(&dir, "backend-process.json", &worker).unwrap();
        supervisor::write_record(
            &dir,
            "backend-result.json",
            &json!({
                "code": null, "signal": 9, "closed_ack": false, "diagnostic": ""
            }),
        )
        .unwrap();
        Self {
            _root: root,
            dir,
            session,
            underlay,
            hidden,
        }
    }

    fn row(&self) -> CachedMount {
        CachedMount {
            mount: Mount::recorded(&self.session, &self.underlay).unwrap(),
            owner: crate::effective_uid(),
            readonly: false,
        }
    }

    fn refuse(&self, rows: Vec<CachedMount>) {
        let mut rows = Some(rows);
        recover(
            &self.dir,
            &self.session,
            &self.underlay,
            |_| Ok(None),
            || Ok(rows.take().unwrap()),
            |_| panic!("unverified unmount"),
        )
        .unwrap_err();
        assert!(self.dir.join("session.json").exists());
    }
}

#[test]
fn dead_worker_releases_only_its_fsid_then_reports_the_signal() {
    let f = Fixture::new();
    let mut rows = [vec![f.row()], vec![]].into_iter();
    let failure = recover(
        &f.dir,
        &f.session,
        &f.underlay,
        |_| Ok(None),
        || Ok(rows.next().unwrap()),
        |selector| {
            assert_eq!(selector, format!("FSID:{}:237", 0xed00fff1_u32 as i32));
            fs::rename(&f.hidden, &f.session.mountpoint).unwrap();
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(failure.exit_code, 1);
    assert!(failure
        .message
        .contains("Backend did not confirm a clean close"));
    assert!(failure.message.contains("signal Some(9)"));
    assert!(!f.dir.exists());
    assert!(f.session.source.exists());
    assert_eq!(Identity::read(&f.session.mountpoint).unwrap(), f.underlay);
}

#[test]
fn live_reused_or_uninspectable_process_blocks_release() {
    let f = Fixture::new();
    for process in [&f.session.process, &f.session.supervisor] {
        let original = process.as_ref().unwrap();
        for birth in [Some(original.birth.as_str()), Some("5678:0"), None] {
            recover(
                &f.dir,
                &f.session,
                &f.underlay,
                |pid| {
                    if pid != original.pid {
                        return Ok(None);
                    }
                    let birth = birth.ok_or_else(retained)?;
                    Ok(Some(Process {
                        pid,
                        birth: birth.into(),
                    }))
                },
                || panic!("mount lookup before both exits"),
                |_| panic!("unverified unmount"),
            )
            .unwrap_err();
            assert!(f.dir.exists());
        }
    }
}

#[test]
fn only_a_confirmed_crash_of_the_published_mounted_worker_qualifies() {
    let f = Fixture::new();
    for (code, signal, ack) in [
        (Some(0), None, true),
        (Some(0), None, false),
        (Some(143), None, true),
        (None, Some(9), true),
        (None, None, false),
        (Some(1), Some(9), false),
        (None, Some(0), false),
    ] {
        supervisor::write_record(
            &f.dir,
            "backend-result.json",
            &json!({
                "code": code, "signal": signal, "closed_ack": ack, "diagnostic": ""
            }),
        )
        .unwrap();
        f.refuse(vec![f.row()]);
    }
    // A pre-attachment failure contradicts the mounted worker's ready record.
    for failure in ["unlock", "prepare"] {
        supervisor::write_record(
            &f.dir,
            "backend-result.json",
            &json!({
                "code": 1, "signal": null, "closed_ack": false,
                "managed_failure": failure, "diagnostic": ""
            }),
        )
        .unwrap();
        f.refuse(vec![f.row()]);
    }
    for name in [
        "backend-ready.json",
        "backend-result.json",
        "backend-process.json",
    ] {
        let f = Fixture::new();
        fs::remove_file(f.dir.join(name)).unwrap();
        f.refuse(vec![f.row()]);
    }
    let f = Fixture::new();
    supervisor::write_record(
        &f.dir,
        "backend-process.json",
        &json!({"pid":41,"birth":"1234:124"}),
    )
    .unwrap();
    f.refuse(vec![f.row()]);
}

#[test]
fn omitted_conflicting_or_replaced_mount_cannot_authorize_release() {
    let f = Fixture::new();
    f.refuse(vec![]);
    f.refuse(vec![f.row(), f.row()]);
    for change in 0..6 {
        let mut row = f.row();
        match change {
            0 => row.mount.fsid[0] ^= 1,
            1 => row.mount.target.push('x'),
            2 => row.mount.source.push('x'),
            3 => row.mount.filesystem = "ufs".into(),
            4 => row.owner ^= 1,
            _ => row.readonly = true,
        }
        f.refuse(vec![row]);
    }
    fs::rename(&f.session.source, f.dir.join("old")).unwrap();
    fs::create_dir(&f.session.source).unwrap();
    f.refuse(vec![f.row()]);
}

#[test]
fn busy_or_unconfirmed_release_keeps_the_journal() {
    for case in 0..5 {
        let f = Fixture::new();
        let mut after = vec![];
        if case == 1 || case == 2 {
            let mut row = f.row();
            if case == 2 {
                row.mount.fsid[1] ^= 1;
            }
            after.push(row);
        }
        let mut rows = [vec![f.row()], after].into_iter();
        recover(
            &f.dir,
            &f.session,
            &f.underlay,
            |_| Ok(None),
            || Ok(rows.next().unwrap()),
            |_| {
                if case == 0 {
                    return Err(AppError::new("busy"));
                }
                if case == 3 {
                    fs::create_dir(&f.session.mountpoint).unwrap();
                } else {
                    fs::rename(&f.hidden, &f.session.mountpoint).unwrap();
                }
                if case == 4 {
                    fs::remove_dir(&f.session.source).unwrap();
                }
                Ok(())
            },
        )
        .unwrap_err();
        assert!(f.dir.join("session.json").exists());
    }
}

#[test]
fn rejects_malformed_fsid_and_replaced_journal() {
    let mut f = Fixture::new();
    let record = f.session.mount_identity.take().unwrap();
    for invalid in [
        record.replace("freebsd-fsid:", "other-fsid:"),
        record.replace("[241,255,0,237,237,0,0,0]", "[0,0,0,0,0,0,0,0]"),
        record.replace("[241,255,0,237,237,0,0,0]", "[1,2]"),
        record.replace("lurker-cryptomator-", "other-"),
        record.replace("fusefs", "ufs"),
    ] {
        f.session.mount_identity = Some(invalid);
        assert!(Mount::recorded(&f.session, &f.underlay).is_err());
    }
    f.session.mount_identity = Some(record);
    supervisor::write_record(&f.dir, "session.json", &json!({})).unwrap();
    f.refuse(vec![f.row()]);
}

#[test]
#[cfg(target_os = "freebsd")]
fn a_recorded_dead_mountpoint_routes_without_realpath() {
    use crate::folder::{managed, process_snapshot, resolve_close_target};
    use std::process::{Command, Stdio};
    let mut f = Fixture::new();
    f.session.managed = Some(managed::Lease::new().unwrap());
    let mut child = Command::new("/bin/cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    f.session.process = process_snapshot(child.id()).unwrap();
    assert!(f.session.process.is_some());
    let sessions = vec![(f.dir, f.session)];
    let target = &sessions[0].1.mountpoint;
    assert!(resolve_close_target(target, &sessions).is_err());
    drop(child.stdin.take());
    assert!(child.wait().unwrap().success());
    assert_eq!(&resolve_close_target(target, &sessions).unwrap(), target);
    assert!(resolve_close_target(&target.join("child"), &sessions).is_err());
}
