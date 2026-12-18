#![cfg(target_os = "linux")]

use lurker_core::validate_request;
use serde_json::json;
use std::fs;

#[test]
fn direct_helper_input_rechecks_aliased_nonfile_sources_before_credentials() {
    // A client can lie about the source kind. A directory alias is a harmless
    // stand-in for an ineligible target, without creating or querying a device.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let alias = root.join("alias");
    fs::create_dir(root.join("dir")).unwrap();
    std::os::unix::fs::symlink("dir", &alias).unwrap();
    fs::write(root.join("plain"), b"public marker").unwrap();
    let mut defects = Vec::new();
    for (name, mut payload) in [
        (
            "claimed regular target",
            json!({"action":"create","target":alias,"size_gb":"1","force":true,"source_kind":"file"}),
        ),
        (
            "directory mount source",
            json!({"action":"mount","source":alias,"mountpoint":root.join("view")}),
        ),
        (
            "foreign tag",
            json!({"action":"mount","source":root.join("plain"),"mountpoint":root.join("view"),"tag":"not-luks"}),
        ),
    ] {
        payload["volume_type"] = json!("veracrypt");
        payload["privilege_mode"] = json!("unprivileged");
        let plain = validate_request(&serde_json::from_value(payload.clone()).unwrap()).err();
        payload["keyfile"] = json!(root.join("missing"));
        let with_key = validate_request(&serde_json::from_value(payload).unwrap()).err();
        if !matches!((plain,with_key),(Some(a),Some(b)) if a.message == b.message && !b.message.to_lowercase().contains("keyfile"))
        {
            defects.push(name);
        }
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 3);
    assert!(
        defects.is_empty(),
        "missing pre-credential policy refusals: {defects:?}"
    );
}

#[test]
fn unprivileged_file_precheck_accepts_new_targets_and_regular_source_aliases() {
    // Pure validation only. There is no provider or filesystem invocation.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let alias = root.join("alias");
    fs::write(root.join("source"), b"public marker").unwrap();
    std::os::unix::fs::symlink("source", &alias).unwrap();
    for mut payload in [
        json!({"action":"create","target":root.join("new"),"size_gb":"1","force":false,"source_kind":"file"}),
        json!({"action":"mount","source":alias,"mountpoint":root.join("view")}),
        json!({"action":"mount","source":alias,"open_only":true,"mountpoint":""}),
    ] {
        payload["volume_type"] = json!("veracrypt");
        payload["privilege_mode"] = json!("unprivileged");
        let result = validate_request(&serde_json::from_value(payload).unwrap());
        if lurker_core::effective_uid() == 0 {
            assert!(result.unwrap_err().message.contains("login user"));
        } else {
            result.unwrap();
        }
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    assert_eq!(fs::read(alias).unwrap(), b"public marker");
}
