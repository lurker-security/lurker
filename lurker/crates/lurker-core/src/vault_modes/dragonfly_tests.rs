//! The independent expectation includes the native paths even if the wrapper
//! is absent on the machine running these tests. Never probe real devices.
use super::{policy, Action, Choice, Fs, Kind, Mode, Reason};
use Action::{Close, Create, Decrypt, Encrypt, Mount, Open, SessionClose, Unmount};
use Fs::{Fat32, Hammer2, Ufs1};
use Kind::{Luks1, Veracrypt};
use Mode::{Privileged, Unprivileged};

const ATTACHMENT: &str =
    "DragonFly BSD requires privileged attachment and mapping of the encrypted file.";

fn expect_refusal(decision: Choice, root: bool) {
    let (reason, text) = if root {
        (
            Reason::PolicyDenied,
            "Unprivileged mode must run as your login user, without sudo.",
        )
    } else {
        (Reason::Unsupported, ATTACHMENT)
    };
    assert_eq!(decision.mode, Unprivileged);
    assert!(!decision.available);
    assert_eq!(decision.reason_code, reason);
    assert_eq!(decision.reason, text);
    assert!(decision.dependencies.is_empty());
    assert!(decision.backend.is_none());
    assert!(decision.filesystem_provider.is_none());
    assert!(decision.filesystem_authorization.is_empty());
    assert_eq!(decision.require().unwrap_err().message, text);
}

#[test]
fn encrypted_vnode_disqualifies_every_user_operation_including_raw_open() {
    for method in [Luks1, Veracrypt] {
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
            for root in [false, true] {
                expect_refusal(
                    policy("dragonfly", action, method, Unprivileged, None, root),
                    root,
                );
                if matches!(action, Create | Encrypt) {
                    for fs in [Ufs1, Hammer2, Fat32] {
                        expect_refusal(
                            policy("dragonfly", action, method, Unprivileged, Some(fs), root),
                            root,
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn native_defaults_and_exchange_remain_independent_of_user_mount_policy() {
    for (kind, backend, default) in [
        (Luks1, "cryptsetup", Ufs1),
        (Veracrypt, "lurker-tcplay", Hammer2),
    ] {
        let native = |action, fs| policy("dragonfly", action, kind, Privileged, fs, false);
        for action in [Create, Encrypt] {
            let choice = native(action, None);
            assert_eq!(choice.filesystem, Some(default));
            assert_eq!(choice.backend, Some(backend));
            assert_eq!(choice.reason_code, Reason::AuthorizationRequired);
            assert!(choice.filesystem_authorization.contains(&"format"));
            for fs in [Ufs1, Hammer2, Fat32, Fs::Ext4, Fs::Exfat, Fs::Ntfs] {
                let allowed = matches!(fs, Ufs1 | Hammer2) || (fs == Fat32 && kind == Veracrypt);
                assert_eq!(native(action, Some(fs)).available, allowed);
            }
        }
        let open = native(Open, None);
        assert!(open.available && open.filesystem_authorization.is_empty());
        assert_eq!(open.backend, Some(backend));
        assert!(open.filesystem_provider.is_none());
        for action in [Mount, Decrypt] {
            let mounted = native(action, None);
            assert_eq!(mounted.backend, Some(backend));
            assert_eq!(
                mounted.filesystem_authorization,
                ["mount", "flush", "unmount"]
            );
        }
        for action in [Close, Unmount, SessionClose] {
            let close = native(action, None);
            assert_eq!(close.reason_code, Reason::SessionOwner);
            assert!(close.dependencies.is_empty());
        }
    }
    for mode in [Privileged, Unprivileged] {
        assert!(!policy("dragonfly", Open, Kind::Luks, mode, None, false).available);
    }
}

#[cfg(target_os = "dragonfly")]
#[test]
fn unavailable_mode_wins_before_keyfile_access_and_bsd_reexec() {
    use crate::actions::{Request, Secrets};
    use std::{ffi::OsString, fs};
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let missing_key = dir.join("never-read");
    let mount = dir.join("no-mount");
    let create = dir.join("no-create");
    let source = dir.join("file");
    let is_root = crate::effective_uid() == 0;
    let expected = if is_root {
        "Unprivileged mode must run as your login user, without sudo."
    } else {
        ATTACHMENT
    };
    for (kind, marker) in [(Luks1, b"LUKS\xba\xbe\x00\x01"), (Veracrypt, b"opaque!!")] {
        fs::write(&source, marker).unwrap();
        for action in [Create, Encrypt, Open, Mount, Decrypt] {
            expect_refusal(super::choice(action, kind, Unprivileged, None), is_root);
            let new_image = matches!(action, Create | Encrypt);
            let source_arg = if new_image { &create } else { &source };
            // For LUKS also exercise the default create and recognized header.
            for explicit in [true, false] {
                if !explicit && kind == Veracrypt {
                    continue;
                }
                for inline in [false, true] {
                    for with_key in [false, true] {
                        let mut argv = vec![OsString::from(action.spec().name)];
                        if explicit {
                            argv.extend(["--method".into(), kind.as_str().into()]);
                        }
                        if inline {
                            argv.push("--mode=unprivileged".into());
                        } else {
                            argv.extend(["--mode".into(), "unprivileged".into()]);
                        }
                        if with_key {
                            argv.extend([
                                "--key-file".into(),
                                missing_key.clone().into_os_string(),
                            ]);
                        }
                        if new_image {
                            argv.push("--size=512MiB".into());
                        }
                        argv.push(source_arg.clone().into_os_string());
                        if matches!(action, Mount | Decrypt) {
                            argv.push(mount.clone().into_os_string());
                        }
                        let error = Request::parse(&argv)
                            .and_then(|request| request.route(&Secrets::default()))
                            .err()
                            .expect("unsupported mode must refuse before dispatch");
                        assert_eq!(error.message, expected);
                        assert_eq!(fs::read(&source).unwrap(), marker);
                        assert_eq!(fs::read_dir(dir).unwrap().count(), 1);
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "dragonfly")]
#[test]
fn direct_helper_requests_refuse_before_credentials_and_backend_probes() {
    use serde_json::json;
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source");
    let missing = dir.path().join("not-a-key");
    let target = dir.path().join("target");
    let mount = dir.path().join("mount");
    let expected = if crate::effective_uid() == 0 {
        "Unprivileged mode must run as your login user, without sudo."
    } else {
        ATTACHMENT
    };
    for (method, marker) in [
        ("luks1", b"LUKS\xba\xbe\x00\x01"),
        ("veracrypt", b"opaque!!"),
    ] {
        std::fs::write(&source, marker).unwrap();
        for payload in [
            json!({"action":"create", "target":target, "source_kind":"file",
                    "volume_type":method,"size_gb":"0.5","force":false,
                    "privilege_mode":"unprivileged"}),
            json!({"action":"mount", "open_only":true,"source":source,"mountpoint":"",
                    "volume_type":method,"privilege_mode":"unprivileged"}),
            json!({"action":"mount", "source":source,"mountpoint":mount,
                    "volume_type":method,"privilege_mode":"unprivileged"}),
        ] {
            for key in [None, Some(&missing)] {
                let mut body = payload.clone();
                body["keyfile"] = json!(key);
                let request = serde_json::from_value::<crate::CommandAction>(body).unwrap();
                let error = crate::validate_request(&request)
                    .expect_err("helper must refuse before authority selection");
                assert_eq!(error.message, expected);
                assert_eq!(std::fs::read(&source).unwrap(), marker);
                assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            }
        }
    }
}
