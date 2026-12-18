//! The login-user refusal must survive known and unknown filesystem choices.
//! No test here dispatches a backend, sends a credential or authorizes a mount.
use super::*;

const REFUSAL: &str =
    "OpenBSD requires administrator access for VeraCrypt and auxiliary FUSE mounts.";

#[test]
fn openbsd_user_vault_is_refused_independently_of_filesystem_authority() {
    use Action::*;
    for action in [
        Create,
        Encrypt,
        Open,
        Mount,
        Decrypt,
        Close,
        Unmount,
        SessionClose,
    ] {
        for filesystem in [
            None,
            Some(Fs::Ufs1),
            Some(Fs::Ufs2),
            Some(Fs::Ntfs),
            Some(Fs::Exfat),
            Some(Fs::Ext4),
        ] {
            let query = |root| {
                policy(
                    "openbsd",
                    action,
                    Kind::Veracrypt,
                    Mode::Unprivileged,
                    filesystem,
                    root,
                )
            };
            let refused = query(false);
            assert_eq!(refused.reason_code, Reason::Unsupported);
            assert!(!refused.available);
            assert!(refused.backend.is_none() && refused.dependencies.is_empty());
            assert!(
                refused.filesystem_provider.is_none()
                    && refused.filesystem_authorization.is_empty()
            );
            assert_eq!(refused.require().unwrap_err().message, REFUSAL);
            let root = query(true);
            assert!(!root.available);
            assert_eq!(root.reason_code, Reason::PolicyDenied);
            assert!(root.backend.is_none() && root.dependencies.is_empty());
        }
    }
}

#[test]
fn openbsd_privileged_vault_keeps_raw_and_filesystem_work_separate() {
    use Action::*;
    let vc = |action, filesystem| {
        policy(
            "openbsd",
            action,
            Kind::Veracrypt,
            Mode::Privileged,
            filesystem,
            false,
        )
    };
    for action in [Create, Encrypt] {
        let default = vc(action, None);
        assert!(default.available);
        assert_eq!(default.filesystem, Some(Fs::Ufs2));
        for fs in [Fs::Ufs1, Fs::Ufs2, Fs::Ntfs, Fs::Exfat] {
            let create = vc(action, Some(fs));
            assert!(create.available);
            assert_eq!(create.reason_code, Reason::AuthorizationRequired);
            assert_eq!(create.filesystem, Some(fs));
            assert_eq!(create.backend, Some("veracrypt-vnd"));
            assert_eq!(create.filesystem_provider, Some("native"));
            assert!(create.filesystem_authorization.contains(&"format"));
        }
        for fs in [
            Fs::Ext4,
            Fs::Xfs,
            Fs::Apfs,
            Fs::Btrfs,
            Fs::Zfs,
            Fs::Hammer2,
            Fs::Fat32,
        ] {
            assert!(!vc(action, Some(fs)).available);
        }
    }
    let raw = vc(Open, None);
    assert!(raw.available);
    assert_eq!(raw.reason_code, Reason::AuthorizationRequired);
    assert_eq!(raw.backend, Some("veracrypt-vnd"));
    assert!(raw.filesystem.is_none() && raw.filesystem_provider.is_none());
    assert!(raw.filesystem_authorization.is_empty());
    for action in [Mount, Decrypt] {
        let mount = vc(action, None);
        assert!(mount.available);
        assert_eq!(mount.backend, Some("veracrypt-vnd"));
        assert_eq!(mount.filesystem_provider, Some("native"));
        assert_eq!(
            mount.filesystem_authorization,
            ["mount", "flush", "unmount"]
        );
    }
    for action in [Close, Unmount, SessionClose] {
        let close = vc(action, None);
        assert_eq!(close.reason_code, Reason::SessionOwner);
        assert!(close.dependencies.is_empty());
    }
}

#[cfg(target_os = "openbsd")]
mod native {
    use super::*;
    use crate::actions::{Request, Secrets};
    use crate::{validate_request, CommandAction};
    use serde_json::json;
    use std::{ffi::OsString, fs, os::unix::fs::MetadataExt, path::Path};

    fn assert_refused(args: &[OsString]) {
        let request = Request::parse(args).expect("valid mode syntax must reach preflight");
        let error = request
            .route(&Secrets::default())
            .err()
            .expect("unsupported mode routed");
        assert_eq!(error.message, REFUSAL);
    }

    fn unchanged(dir: &Path, before: &(u64, u64, u64, i64, i64)) {
        let source = dir.join("existing.hc");
        assert_eq!(snapshot(&source), *before);
        assert_eq!(fs::read(&source).unwrap(), b"inert refusal fixture");
        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
    }

    fn snapshot(path: &Path) -> (u64, u64, u64, i64, i64) {
        let m = fs::symlink_metadata(path).unwrap();
        assert!(m.is_file());
        (m.dev(), m.ino(), m.nlink(), m.ctime(), m.ctime_nsec())
    }

    #[test]
    fn openbsd_parser_refuses_before_credentials_or_bsd_reexec() {
        assert_ne!(crate::effective_uid(), 0, "run as an ordinary account");
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("existing.hc");
        fs::write(&source, b"inert refusal fixture").unwrap();
        let before = snapshot(&source);
        let target = dir.path().join("new.hc");
        let mount = dir.path().join("not-created");
        let absent_key = dir.path().join("must-not-be-opened");
        let mut cases = 0;
        for action in ["create", "encrypt", "open", "mount", "decrypt"] {
            for mode in [
                &["--mode", "unprivileged"][..],
                &["--mode=unprivileged"][..],
            ] {
                for keyfile in [false, true] {
                    let mut argv: Vec<OsString> = vec![action.into(), "--method=veracrypt".into()];
                    argv.extend(mode.iter().map(OsString::from));
                    if keyfile {
                        argv.extend([
                            OsString::from("--key-file"),
                            absent_key.clone().into_os_string(),
                        ]);
                    }
                    if matches!(action, "create" | "encrypt") {
                        for fs in ["ufs1", "ufs2", "ntfs", "exfat"] {
                            for cipher in ["aes", "serpent", "twofish"] {
                                let mut create = argv.clone();
                                create.extend([
                                    OsString::from("--size=512MiB"),
                                    format!("--filesystem={fs}").into(),
                                    format!("--cipher={cipher}").into(),
                                    target.clone().into_os_string(),
                                ]);
                                assert_refused(&create);
                                unchanged(dir.path(), &before);
                                cases += 1;
                            }
                        }
                    } else {
                        argv.push(source.clone().into_os_string());
                        if action != "open" {
                            argv.push(mount.clone().into_os_string());
                        }
                        assert_refused(&argv);
                        unchanged(dir.path(), &before);
                        cases += 1;
                    }
                }
            }
        }
        assert_eq!(cases, 108);
    }

    #[test]
    fn openbsd_unprivileged_close_assertions_cannot_reach_native_dispatch() {
        assert_ne!(crate::effective_uid(), 0, "run as an ordinary account");
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("existing.hc");
        fs::write(&source, b"inert refusal fixture").unwrap();
        let before = snapshot(&source);
        for action in ["close", "unmount", "sessionClose"] {
            let request = Request::parse(&[
                action.into(),
                "--method=veracrypt".into(),
                "--mode=unprivileged".into(),
                source.clone().into_os_string(),
            ])
            .unwrap();
            let error = request
                .route(&Secrets::default())
                .err()
                .expect("mismatched owner routed");
            assert_eq!(
                error.message,
                "Mode or method does not match the active file vault owner."
            );
            unchanged(dir.path(), &before);
        }
    }

    #[test]
    fn openbsd_helper_preflight_refuses_before_even_a_missing_keyfile() {
        assert_ne!(crate::effective_uid(), 0, "run as an ordinary account");
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("existing.hc");
        fs::write(&source, b"inert refusal fixture").unwrap();
        let before = snapshot(&source);
        for request in [
            json!({"action":"create", "target":dir.path().join("new.hc"), "size_gb":"0.5", "cipher":"aes", "filesystem":"ufs2", "force":false, "source_kind":"file"}),
            json!({"action":"mount", "open_only":true, "source":source, "mountpoint":""}),
            json!({"action":"mount", "open_only":false, "source":source, "mountpoint":dir.path().join("not-created")}),
        ] {
            for keyfile in [false, true] {
                let mut json = request.clone();
                json["volume_type"] = json!("veracrypt");
                json["privilege_mode"] = json!("unprivileged");
                if keyfile {
                    json["keyfile"] = json!(dir.path().join("must-not-be-opened"));
                }
                let command = serde_json::from_value::<CommandAction>(json).unwrap();
                assert_eq!(validate_request(&command).unwrap_err().message, REFUSAL);
                unchanged(dir.path(), &before);
            }
        }
    }
}
