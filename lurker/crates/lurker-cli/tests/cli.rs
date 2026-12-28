#![cfg(target_os = "linux")]

#[path = "../../test_scratch.rs"]
mod test_scratch;

use std::process::Command;

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_lurker"))
        .args(args)
        .env("PATH", "")
        .output()
        .unwrap()
}
#[test]
fn help_documents_linux_formats_and_capability_selected_access() {
    for args in [vec!["help"], vec!["--help"], vec!["-h"]] {
        let out = cli(&args);
        assert!(out.status.success());
        let text = String::from_utf8_lossy(&out.stdout);
        for word in [
            "veracrypt",
            "luks",
            "serpent",
            "twofish",
            "--key-file",
            "--new-key-file",
            "keyslots",
            "addKey",
            "removeKey",
        ] {
            assert!(text.contains(word));
        }
        assert!(!text.contains("--readonly"));
        assert!(text.contains("Mount access follows filesystem and driver capabilities."));
    }
}
#[test]
fn removed_readonly_option_fails_before_crypto_tools() {
    for args in [
        vec!["create", "--readonly", "vault", "1"],
        vec!["mount", "--readonly", "vault", "/mnt/test"],
        vec!["mount", "--readonly=true", "vault", "/mnt/test"],
        vec!["unmount", "--readonly", "/mnt/test"],
    ] {
        let out = cli(&args);
        assert!(!out.status.success(), "accepted {args:?}");
        assert!(String::from_utf8_lossy(&out.stderr).contains("Option --readonly was removed."));
    }
}
#[test]
fn invalid_options_and_actions_fail_without_crypto_tools() {
    for args in [
        vec![],
        vec!["invalid"],
        vec!["create", "--type", "auto", "vault", "1"],
        vec!["createvc", "--type", "luks", "vault", "1"],
        vec!["create", "--cipher", "cascade", "vault", "1"],
        vec!["create", "--readonly", "vault", "1"],
        vec!["unmount", "--readonly", "/mnt/test"],
        vec!["mount", "--cipher", "aes", "vault", "/mnt/test"],
        vec!["--type"],
        vec!["--cipher"],
        vec!["--color", "invalid"],
    ] {
        let out = cli(&args);
        assert!(!out.status.success(), "accepted {args:?}");
    }
}
#[test]
fn missing_tools_are_reported_before_creating_a_file() {
    let dir = test_scratch::directory(lurker_core::effective_uid()).unwrap().join(format!("lurker-cli-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("create.img");
    let out = cli(&["create", "--size", "256MiB", file.to_str().unwrap()]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cryptsetup"));
    assert!(!file.exists());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn help_and_usage_have_the_same_contract() {
    let guide = include_str!("../../../../docs/usage.html");
    let mut rows = 0;
    for spec in lurker_core::actions::ACTIONS {
        let output = cli(&[spec.name, "--help"]);
        assert!(output.status.success(), "{}", spec.name);
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(help.contains(spec.name));
        for option in spec.options.split_whitespace() {
            assert!(help.contains(&format!("--{option}")));
        }
        for (group, methods) in [
            (
                "vault",
                "luks1 luks2 veracrypt apple geli cgd softraid",
            ),
            ("directory", "gocryptfs cryfs cryptomator pefs"),
            ("file", "age gnupg openssl"),
        ] {
            let marker = format!("<tr id=\"{group}-{}\">", spec.name);
            let count = guide.matches(&marker).count();
            let expected = usize::from(methods.split_whitespace().any(|m| spec.supports(m)));
            assert_eq!(count, expected, "{marker}");
            rows += count;
        }
    }
    // The guide gives this open option its own row outside the action catalog.
    let marker = "<tr id=\"vault-no-mount\">";
    let count = guide.matches(marker).count();
    assert_eq!(count, 1);
    let (_, unlock) = guide.split_once(marker).unwrap();
    let (row, _) = unlock.split_once("</tr>").unwrap();
    assert!(row.contains("lurker open --no-mount"));
    assert_eq!(rows + count, 42);
}

#[test]
fn lifecycle_aliases_have_identical_help_and_errors() {
    for (alias, name) in [("mount", "open"), ("unmount", "close")] {
        let help = cli(&[name, "--help"]);
        assert!(help.status.success());
        assert_eq!(cli(&[alias, "--help"]).stdout, help.stdout);
        let invalid = cli(&[alias]);
        assert!(!invalid.status.success());
        assert_eq!(invalid.stderr, cli(&[name]).stderr);
    }
}
#[test]
fn file_commands_reject_storage_before_dispatch() {
    for verb in ["encrypt", "decrypt"] {
        let help = cli(&[verb, "--help"]);
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains("INPUT OUTPUT") && text.contains("age gnupg openssl"));
        assert!(!text.contains("Storage") && !text.contains("--mode"));
        for method in ["luks2", "cryfs"] {
            let result = cli(&[verb, "--method", method, "source", "destination"]);
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("Unsupported method"));
        }
    }
    assert!(!cli(&["encrypt", "source"]).status.success());
}

#[test]
fn reject_retired_names() {
    for action in [
        "createvc",
        "suspend",
        "resume",
        "umount",
        "keyslots",
        "add-key",
        "remove-key",
        "session-close",
        "resize",
        "convert",
        "enableEncryption",
        "disableEncryption",
        "replaceEncryption",
        "migrateEncryption",
        "methodList",
        "methodBenchmark",
        "sessionList",
        "sessionStatus",
        "sessionClose",
        "list",
        "reencrypt",
        "protectKey",
        "addRecipient",
    ] {
        assert!(!cli(&[action, "--help"]).status.success());
    }
    for flag in ["--type", "--privileged", "--unprivileged", "--public-key"] {
        assert!(!cli(&["encrypt", flag, "file"]).status.success());
    }
}

#[test]
fn shredder_requires_a_single_file_and_terminal_confirmation() {
    let dir = tempfile::tempdir_in(test_scratch::directory(lurker_core::effective_uid()).unwrap()).unwrap();
    let path = dir.path().join("input");
    std::fs::write(&path, b"unchanged").unwrap();
    let file = path.to_str().unwrap();
    for action in ["scramble", "shred"] {
        let output = cli(&[action, file]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("confirmation at a terminal"));
        for args in [
            vec![action],
            vec![action, file, file],
            vec![action, "--force", file],
        ] {
            assert!(!cli(&args).status.success());
        }
        assert_eq!(std::fs::read(&path).unwrap(), b"unchanged");
    }
}

#[test]
fn retired_actions_leave_the_source_untouched() {
    let dir = tempfile::tempdir_in(test_scratch::directory(lurker_core::effective_uid()).unwrap()).unwrap();
    let source = dir.path().join("source");
    std::fs::write(&source, b"untouched").unwrap();
    let path = source.to_str().unwrap();
    for action in [
        "enableEncryption",
        "disableEncryption",
        "replaceEncryption",
        "migrateEncryption",
        "resize",
        "convert",
    ] {
        assert!(!cli(&[action, path]).status.success());
    }
    for method in ["age", "gnupg", "openssl"] {
        assert!(
            !cli(&["changeKey", "--method", method, "--private-key", path])
                .status
                .success()
        );
    }
    assert_eq!(std::fs::read(&source).unwrap(), b"untouched");
}
