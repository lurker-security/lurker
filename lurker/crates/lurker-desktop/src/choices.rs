//! Expanding path and credential choices. Only the active value is projected
//! into a request. Inactive drafts belong to this form, never the session.
use crate::{logic, Alternative, Field, MainWindow};
use lurker_core::actions::{Action, Request};
use slint::{ComponentHandle, Model};

pub fn alternative(label: &str, kind: &str, hint: &str) -> Alternative {
    Alternative {
        label: label.into(),
        kind: kind.into(),
        hint: hint.into(),
        ..Default::default()
    }
}

pub fn target(action: Action) -> Field {
    let mut options = vec![
        alternative("Device", "device", "Device path"),
        if action == Action::Create {
            alternative("Vault File", "save", "New vault path")
        } else {
            alternative("Vault File", "file", "Select a vault file")
        },
    ];
    if action == Action::Close {
        options.push(alternative("Mount Point", "folder", "Current mount point"));
    }
    Field {
        key: "@source".into(),
        label: "Target".into(),
        alternatives: logic::model(options),
        active: -1,
        ..Default::default()
    }
}

fn credential_option(
    key: &str,
    label: &str,
    kind: &str,
    hint: &str,
    generate: bool,
) -> Alternative {
    Alternative {
        key: key.into(),
        generate,
        ..alternative(label, kind, hint)
    }
}

pub fn credential(label: &str, new: bool, file: Option<&str>) -> Field {
    let secret = if new { "$new" } else { "$current" };
    let mut options = Vec::new();
    if let Some(key) = file {
        options.push(credential_option(
            key,
            "Keyfile",
            "file",
            "Select a key file",
            new,
        ));
    }
    options.push(credential_option(
        secret,
        "Passphrase",
        "secret",
        if new {
            "Enter a new passphrase"
        } else {
            "Enter the current passphrase"
        },
        new,
    ));
    let mut field = Field {
        key: secret.into(),
        label: label.into(),
        alternatives: logic::model(options),
        active: -1,
        ..Default::default()
    };
    if file.is_none() {
        activate(&mut field, 0);
    }
    field
}

pub const GPG_KEY_HINT: &str = "Passphrase on the first line";
pub const CMS_KEY_HINT: &str = "32-byte AES key or 64 hex digits";

/// Keep the backend-specific file combinations. The optional extra
/// recipient, matching CMS certificate and combined inputs are conditional.
pub fn file_credentials(fields: &mut Vec<Field>, action: Action, method: &str) {
    let encrypt = action == Action::Encrypt;
    let combined = encrypt && method != "age";
    let mut options = vec![];
    if encrypt {
        let gpg = method == "gnupg";
        options.push(credential_option(
            "recipient",
            "Recipient",
            if gpg { "text" } else { "file" },
            if gpg {
                "Fingerprint or public key file"
            } else {
                "Choose recipient"
            },
            false,
        ));
    } else if method == "gnupg" {
        options.push(credential_option("", "Keyring", "none", "", false));
    } else {
        options.push(credential_option(
            "private-key",
            "Private Key",
            "file",
            "Identity or key path",
            false,
        ));
    }
    let passphrase = credential_option(
        if encrypt { "$new" } else { "$current" },
        "Passphrase",
        "secret",
        "Enter a passphrase",
        encrypt,
    );
    options.push(passphrase.clone());
    if method == "gnupg" {
        let keyfile = credential_option("passphrase-file", "Keyfile", "file", GPG_KEY_HINT, false);
        options.push(keyfile.clone());
        if encrypt {
            fields.push(Field {
                key: "$new".into(),
                label: "Shared secret".into(),
                alternatives: logic::model(vec![keyfile, passphrase]),
                active: -1,
                ..Default::default()
            });
        }
    } else if method == "openssl" {
        options.push(credential_option(
            "key-file",
            "Keyfile",
            "file",
            CMS_KEY_HINT,
            encrypt,
        ));
    }
    if combined {
        options.push(credential_option("", "Combined", "none", "", false));
    }
    fields.retain_mut(|f| {
        match f.key.as_str() {
            "recipient" if f.label == "More recipients" => f.depends = "Recipient".into(),
            "certificate" => f.depends = "Private Key".into(),
            "private-key" | "recipient" | "passphrase-file" | "key-file" | "$current" | "$new" => {
                if !combined {
                    return false;
                }
                f.depends = "Combined".into();
            }
            _ => (),
        }
        true
    });
    fields.insert(
        2,
        Field {
            key: "$file".into(),
            label: "Credential".into(),
            active: -1,
            alternatives: logic::model(options),
            ..Default::default()
        },
    );
}

pub fn selected(f: &Field) -> Option<Alternative> {
    f.alternatives.row_data(f.active as usize)
}

pub fn project(fields: Vec<Field>) -> Vec<Field> {
    let file_choice = fields
        .iter()
        .find(|f| f.key == "$file")
        .and_then(selected)
        .map(|a| a.label)
        .unwrap_or_default();
    let upgrade = fields
        .iter()
        .any(|f| f.key == "upgrade-kdf" && !f.value.is_empty());
    fields
        .into_iter()
        .filter_map(|mut f| {
            if !f.depends.is_empty() && f.depends != file_choice && file_choice != "Combined" {
                return None;
            }
            if upgrade && f.key == "$new" {
                return None;
            }
            if f.alternatives.row_count() > 0 && f.key != "@source" {
                let selected = selected(&f)?;
                if selected.kind == "none" {
                    return None;
                }
                f.key = selected.key;
                f.kind = selected.kind;
            }
            Some(f)
        })
        .collect()
}

// Clear both the visible credential and its collapsed alternatives.
pub fn clear_credentials(f: &mut Field) -> bool {
    if !matches!(f.key.as_str(), "$current" | "$new" | "$file") {
        return false;
    }
    f.value = Default::default();
    for (i, mut option) in f.alternatives.iter().enumerate() {
        option.draft = Default::default();
        f.alternatives.set_row_data(i, option);
    }
    true
}

pub fn activate(field: &mut Field, index: i32) {
    field.pending = false;
    if field.active == index {
        return;
    }
    if let Some(mut old) = field.alternatives.row_data(field.active as usize) {
        old.draft = std::mem::take(&mut field.value);
        field.alternatives.set_row_data(field.active as usize, old);
    }
    field.active = index;
    if let Some(mut option) = field.alternatives.row_data(index as usize) {
        field.kind = option.kind.clone();
        field.hint = option.hint.clone();
        field.value = std::mem::take(&mut option.draft);
        field.alternatives.set_row_data(index as usize, option);
    } else {
        field.value = Default::default();
        field.kind = Default::default();
    }
}

pub fn set_target(field: &mut Field, value: &str) {
    if field.alternatives.row_count() > 0 {
        let index = if std::path::Path::new(value).starts_with("/dev") {
            0
        } else {
            1
        };
        activate(field, index);
    }
    field.value = value.into();
}

fn refresh(w: &MainWindow) {
    let fields = w.get_fields();
    let target = fields.iter().find(|field| field.key == "@source");
    w.set_device_target(target.as_ref().is_some_and(|f| f.kind == "device"));
    let auth = fields
        .iter()
        .find(|f| {
            matches!(f.key.as_str(), "$current" | "$new" | "$file")
                && f.alternatives.row_count() > 0
        })
        .and_then(|field| selected(&field))
        .map(|a| a.label);
    w.set_auth(auth.unwrap_or_default());
    w.invoke_destination_edited();
}

// Record only the fields cleared before this click. The dispatch itself may
// clear a different field, or resume editing one by opening a native picker.
pub fn finish_clear(w: &MainWindow, row: usize) {
    let fields = w.get_fields();
    if let Some(mut field) = fields.row_data(row).filter(|f| f.pending) {
        activate(&mut field, -1);
        fields.set_row_data(row, field);
        refresh(w);
    }
}

pub fn editing(w: &MainWindow, row: usize) -> Option<Field> {
    let fields = w.get_fields();
    let mut field = fields.row_data(row)?;
    if field.pending {
        field.pending = false;
        fields.set_row_data(row, field.clone());
    }
    Some(field)
}

fn generate(row: usize, window: &MainWindow) {
    if window.get_busy() {
        return;
    }
    let Some(field) = editing(window, row) else {
        return;
    };
    let Some(option) = selected(&field).filter(|a| a.generate) else {
        return;
    };
    if option.kind == "secret" {
        match lurker_core::generate_passphrase() {
            Ok(value) => crate::update(window, row, &value),
            Err(e) => crate::show(window, Err(e.message)),
        }
        return;
    }
    window.set_busy(true);
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let result = crate::picker("save").and_then(|path| {
            let Some(path) = path else { return Ok(None) };
            Request::parse(&["generateKeyFile".into(), "--".into(), path.clone().into()])
                .and_then(|req| req.generate())
                .map_err(|e| e.message)?;
            Ok(Some(path))
        });
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            match result {
                Ok(Some(path)) => crate::update(&w, row, &path),
                Ok(None) => (),
                Err(e) => crate::show(&w, Err(e)),
            }
        });
    });
}

pub fn bind(window: &MainWindow) {
    let weak = window.as_weak();
    window.on_generate_into(move |row| {
        if let Some(w) = weak.upgrade() {
            generate(row as usize, &w);
        }
    });
    let weak = window.as_weak();
    window.on_expand(move |row, index| {
        let Some(w) = weak.upgrade() else { return };
        if w.get_busy() {
            return;
        }
        let fields = w.get_fields();
        let Some(mut field) = fields.row_data(row as usize) else {
            return;
        };
        if index < 0 {
            field.value = Default::default();
            // Single-method password fields are always directly editable.
            field.pending = field.alternatives.row_count() > 1;
        } else {
            activate(&mut field, index);
        }
        let browse = !field.pending
            && field.value.is_empty()
            && matches!(field.kind.as_str(), "file" | "save" | "folder" | "device");
        fields.set_row_data(row as usize, field);
        refresh(&w);
        if browse {
            w.invoke_browse(row);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_targets_close_and_devices_omit_size() {
        let mut field = target(Action::Close);
        activate(&mut field, 2);
        field.value = "/point".into();
        let (args, _) = logic::prepare("close", "Automatic", vec![field], false).unwrap();
        assert_eq!(args, ["close", "--", "/point"]);

        let mut field = target(Action::Create);
        set_target(&mut field, "/dev/example");
        let size = Field {
            key: "size".into(),
            value: "1.5".into(),
            unit: "GiB".into(),
            kind: "size".into(),
            ..Default::default()
        };
        let key = Field {
            key: "key-file".into(),
            value: "/key".into(),
            ..Default::default()
        };
        let (args, _) = logic::prepare(
            "create",
            "luks2",
            vec![field.clone(), size.clone(), key.clone()],
            false,
        )
        .unwrap();
        assert!(!args.iter().any(|s| s == "--size"));
        set_target(&mut field, "/vault");
        let (args, _) = logic::prepare("create", "luks2", vec![field, size, key], false).unwrap();
        assert!(args.windows(2).any(|w| w == ["--size", "1.5GiB"]));
    }

    #[test]
    fn switching_targets_restores_only_the_chosen_path() {
        let mut f = target(Action::Close);
        set_target(&mut f, "/vault");
        activate(&mut f, 0);
        f.value = "/dev/example".into();
        activate(&mut f, 1);
        assert_eq!(f.value, "/vault");
        activate(&mut f, 0);
        assert_eq!(f.value, "/dev/example");
        assert_eq!(f.kind, "device");
        activate(&mut f, 2);
        assert_eq!(f.kind, "folder");
        assert!(f.value.is_empty());
        assert_eq!(target(Action::Open).alternatives.row_count(), 2);
    }
}
