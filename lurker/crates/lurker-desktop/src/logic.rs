use crate::{
    navigation::{self, methods, title},
    shredder, Field, MainWindow,
};
use lurker_core::actions::{
    Action::{self, *},
    Request, Secrets,
};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::{
    ffi::OsString,
    path::{Path, PathBuf},
    rc::Rc,
};

pub fn model<T: Clone + 'static>(values: Vec<T>) -> ModelRc<T> {
    Rc::new(VecModel::from(values)).into()
}
pub fn strings<'a>(values: impl IntoIterator<Item = &'a str>) -> ModelRc<SharedString> {
    model(values.into_iter().map(Into::into).collect())
}
pub fn select(window: &MainWindow, name: &str, choice: Option<&str>) {
    let Some(action) = Action::parse(name) else {
        return;
    };
    let spec = action.spec();
    let os = std::env::consts::OS;
    let tab = match action {
        GenerateKeyPair => 2,
        Benchmark | Check => window.get_scope(),
        _ => window.get_form_tab(),
    };
    if !matches!(action, Scramble | Shred) {
        shredder::clear(window);
    }
    window.set_generated("".into());
    if matches!(action, Benchmark | Check) {
        window.set_scopes(strings(["Vault", "Directory", "File"]));
        window.set_scope_reasons(strings((0..3).map(|i| {
            if methods(spec, i, os).is_empty() {
                "Unsupported host"
            } else {
                ""
            }
        })));
    }
    let selected_tab = window.get_tab();
    let (mut options, action) = if spec.group == "Keys" && tab == 0 && !window.get_session_dialog()
    {
        let mut choices = Vec::new();
        for variant in navigation::variants("Keys", tab, os, "") {
            for m in methods(variant.spec(), tab, os) {
                if !choices.contains(&m) {
                    choices.push(m);
                }
            }
        }
        let selected = choice
            .filter(|m| choices.contains(m))
            .or_else(|| methods(spec, tab, os).first().copied())
            .unwrap_or("");
        let variants = navigation::variants("Keys", tab, os, selected);
        let action = if variants.contains(&action) {
            action
        } else {
            variants.first().copied().unwrap_or(action)
        };
        (choices, action)
    } else {
        (methods(spec, tab, os), action)
    };
    let spec = action.spec();
    if tab == 0 {
        if let Some(index) = options.iter().position(|m| *m == "veracrypt") {
            let method = options.remove(index);
            options.insert(0, method);
        }
    }
    if tab == 0 && os == "linux" {
        if let Some(index) = options.iter().position(|m| *m == "luks1") {
            let method = options.remove(index);
            options.push(method);
        }
    }
    let name = spec.name;
    if action == Session || !spec.accepts("method") {
        options.clear()
    } else if matches!(
        action,
        Open | Mount | Close | Unmount | MetadataDump | Check
    ) && tab != 2
    {
        options.insert(0, "Automatic")
    }
    let default = lurker_core::actions::method_name(lurker_core::VolumeType::default_create());
    let method = choice
        .filter(|m| options.contains(m))
        .or_else(|| {
            if options.contains(&"Automatic") {
                Some("Automatic")
            } else if action == Create && tab == 0 && options.contains(&default) {
                Some(default)
            } else {
                None
            }
        })
        .or_else(|| options.first().copied())
        .unwrap_or("");
    let unified = matches!(spec.group, "Keys" | "Metadata");
    if unified {
        let filter = if spec.group == "Keys" { method } else { "" };
        let variants = navigation::variants(spec.group, tab, os, filter);
        window.set_variants(strings(variants.iter().map(|a| a.spec().name)));
        window.set_variant_labels(strings(
            variants.iter().map(|a| navigation::variant_title(*a, tab)),
        ));
        window.set_variant_index(variants.iter().position(|a| *a == action).unwrap_or(0) as i32);
        window.set_page(
            navigation::actions(tab, os)
                .iter()
                .find(|s| s.group == spec.group)
                .map_or(name, |s| s.name)
                .into(),
        );
    } else {
        window.set_variants(Default::default());
        window.set_page(
            if spec.group == "Generation" {
                GeneratePassphrase.spec().name
            } else {
                name
            }
            .into(),
        );
    }
    window.set_method_overflow(if os == "linux" && tab == 0 {
        options.iter().position(|m| *m == "luks1").map_or(-1, |i| i as i32)
    } else { -1 });
    window.set_method_index(options.iter().position(|m| *m == method).unwrap_or(0) as i32);
    window.set_method_labels(strings(options.iter().map(|m| navigation::method_label(m))));
    let noun = ["vault", "directory", "file", "file"][tab as usize];
    let heading = match action {
        Create | Mount | Unmount | Open | Close | Encrypt | Decrypt => {
            format!("{} {noun}", title(action))
        }
        _ if unified => navigation::variant_title(action, tab).to_owned(),
        _ => title(action),
    };
    let description = match (action, tab) {
        (Create, 0) => "Initialize a new encrypted container or a dedicated device.",
        (Create, 1) => "Initialize an empty encrypted directory. Open it to add files.",
        (Encrypt, 2) => "Write an encrypted copy and leave the original file intact.",
        (Decrypt, 2) => "Write a separate plaintext file using one matching credential.",
        (Open, _) => "Unlock the vault and optionally mount its filesystem.",
        (Close, _) => "Unmount to keep a vault unlocked, or close it to lock it.",
        (Unmount, 0) if cfg!(target_os = "macos") => {
            "Unmount the filesystem. macOS locks encrypted APFS devices. Vault files stay open."
        }
        (Unmount, 0) => "Unmount the filesystem and keep the vault unlocked.",
        (Unmount, 1) => "Close the encrypted directory session and end plaintext access.",
        (Mount, _) => "Unlock the source and expose its contents at a mountpoint.",
        (ChangeKey, 0) if method == "veracrypt" => {
            "Answer VeraCrypt’s prompts in the next dialog. Send each credential only when requested."
        }
        (Session, _) => "View open vaults and encrypted directories.",
        (GeneratePassphrase, _) => "Choose a length and the characters to include.",
        _ => spec.purpose,
    };
    window.set_button_label(match action {
        Open => "Open Vault".into(),
        Close => "Close Vault".into(),
        _ => heading.as_str().into(),
    });
    window.set_heading(if unified && !window.get_session_dialog() {
        spec.group.into()
    } else {
        heading.into()
    });
    window.set_group(spec.group.to_owned().into());
    window.set_description(description.into());
    if choice.is_none() || window.get_action() != name {
        window.set_requested_mode("".into());
    }
    let probe = window.get_action() != name || choice.is_none();
    window.set_action(name.into());
    if probe {
        window.set_method_reasons(Default::default());
    }
    if !options.is_empty() && probe {
        let methods = options.clone();
        let action = name.to_owned();
        let weak = window.as_weak();
        std::thread::spawn(move || {
            let reasons: Vec<_> = methods
                .iter()
                .map(|method| {
                    if *method == "Automatic" {
                        String::new()
                    } else {
                        lurker_core::actions::availability(method)
                            .err()
                            .unwrap_or_default()
                    }
                })
                .collect();
            let _ = weak.upgrade_in_event_loop(move |w| {
                if w.get_tab() == selected_tab
                    && w.get_action() == action
                    && w.get_methods().iter().map(|s| s.to_string()).eq(methods)
                {
                    w.set_method_reasons(strings(reasons.iter().map(String::as_str)));
                }
            });
        });
    }
    window.set_methods(strings(options));
    window.set_method(method.into());
    let mut fields = form(action, tab, method);
    window.set_auth("".into());
    if choice.is_some() {
        let old = window.get_fields();
        for field in fields
            .iter_mut()
            .filter(|f| matches!(f.key.as_str(), "@source" | "@dest" | "filesystem" | "size"))
        {
            if let Some(v) = old.iter().find(|f| f.key == field.key) {
                if field.key != "filesystem" || field.choices.iter().any(|name| name == v.value) {
                    if field.alternatives.row_count() > 0 && v.alternatives.row_count() > 0 {
                        *field = v;
                    } else {
                        field.value = v.value;
                        field.unit = v.unit;
                        field.checked = v.checked;
                    }
                }
            }
        }
    }
    window.set_can_drop(
        matches!(action, Scramble | Shred)
            || tab == 2
                && fields
                    .iter()
                    .any(|f| f.key == "@source" && f.kind == "file"),
    );
    if window.get_dialog_live() && action == Mount {
        fields.retain(|f| matches!(f.key.as_str(), "@source" | "@dest"));
        window.set_description("Expose this open vault at an empty mount point.".into());
    }
    apply_fields(window, fields);
}

fn apply_fields(window: &MainWindow, mut fields: Vec<Field>) {
    fields.sort_by_key(|field| match field.key.as_str() {
        "@dest" if field.kind == "mount" => 3,
        "filesystem" | "cipher" | "force" | "tag" | "degraded" => 2,
        "key-slot" | "new-key-slot" | "upgrade-kdf" => 1,
        _ => 0,
    });
    window.set_upgrade(false);
    window.set_filesystem_revision(window.get_filesystem_revision().wrapping_add(1));
    window.set_filesystem_device(false);
    window.set_mount_target(
        fields
            .iter()
            .any(|f| f.key == "@source" && f.alternatives.row_count() > 0 && f.kind == "folder"),
    );
    window.set_device_target(fields.iter().any(|f| f.kind == "device"));
    window.set_fields(model(fields));
    crate::filesystems::refresh(window, true);
    crate::modes::refresh(window);
}
fn field(key: &str, label: &str, kind: &str, hint: &str) -> Field {
    Field {
        key: key.into(),
        label: label.into(),
        kind: kind.into(),
        hint: hint.into(),
        unit: if kind == "size" {
            "GiB".into()
        } else {
            Default::default()
        },
        ..Default::default()
    }
}
fn select_field(key: &str, label: &str, options: &[&str]) -> Field {
    Field {
        value: options[0].into(),
        choices: strings(options.iter().copied()),
        ..field(key, label, "select", "")
    }
}
pub(super) fn form(a: Action, tab: i32, m: &str) -> Vec<Field> {
    if matches!(a, Scramble | Shred | Session) {
        return Vec::new();
    }
    if a == GeneratePassphrase {
        let mut length = field("length", "Length", "number", "1–4096");
        length.minimum = 1;
        length.maximum = 4096;
        length.value = "43".into();
        let mut fields = vec![length];
        for (key, label, sample) in [
            ("uppercase", "Uppercase", "A–Z"),
            ("lowercase", "Lowercase", "a–z"),
            ("numbers", "Numbers", "0–9"),
            (
                "special-characters",
                "Special characters",
                "Punctuation and symbols",
            ),
            ("space", "Space", "Include spaces"),
        ] {
            let mut option = field(key, label, "flag", sample);
            if key != "space" {
                option.value = "yes".into();
            }
            fields.push(option);
        }
        return fields;
    }
    let file = tab == 2;
    let directory = tab == 1;
    let gpg = m == "gnupg";
    let cms = m == "openssl";
    let luks = matches!(m, "luks1" | "luks2");
    let mut fields = vec![];
    let mut add =
        |key: &str, label: &str, kind: &str, hint: &str| fields.push(field(key, label, kind, hint));
    if a.spec().max > 0 && !(file && (a == RecipientExport && !gpg)) {
        let (label, kind, hint) = match a {
            GenerateKeyFile => ("Key file", "save", "New path for 32 random bytes"),
            RecipientExport => ("Fingerprint", "text", "Full OpenPGP fingerprint"),
            Create if directory => ("Directory", "save", "New or empty encrypted directory"),
            Create => ("Destination", "save", "New container path or device"),
            Check if file => ("Input file", "file", "Leave blank to check a key"),
            Unmount if directory => ("Target", "folder", "Encrypted directory or mount point"),
            Unmount => ("Target", "text", "Source, mapping or mountpoint"),
            _ if file => ("Input file", "file", "Choose a regular file"),
            _ if directory => ("Directory", "folder", "Encrypted directory path"),
            _ => ("Source", "file", "Container path or device"),
        };
        add("@source", label, kind, hint);
    }
    if a.spec().max == 2 {
        match a {
            Mount => add(
                "@dest",
                "Mount Point",
                "folder",
                "Empty directory for plaintext access",
            ),
            SignatureCreate | SignatureVerify => add(
                "@dest",
                "Signature",
                if a == SignatureCreate { "save" } else { "file" },
                "Detached signature path",
            ),
            _ => add("@dest", "Destination", "save", "Path for the new output"),
        }
    }
    if matches!(a, Create) && !directory {
        add("size", "Size", "size", "e.g. 1.5")
    }
    if m == "raid1c" && a.spec().accepts("member") {
        add("member", "Second member", "file", "Mirror member path")
    }
    if m == "raid1c" && a.spec().accepts("degraded") {
        add("degraded", "Recovery", "flag", "Allow a degraded mirror")
    }
    if a.spec().accepts("tag")
        && tab == 0
        && cfg!(target_os = "linux")
        && (luks || m == "Automatic")
    {
        add("tag", "Mapping tag", "text", "Optional, for Linux LUKS")
    }
    if file {
        if a == GenerateKeyPair && gpg {
            add("user-id", "User ID", "text", "Name and email")
        }
        if a.spec().accepts("signer") {
            add(
                "signer",
                "Signer",
                if gpg { "text" } else { "file" },
                if gpg {
                    "Full signing fingerprint"
                } else {
                    "Signer certificate"
                },
            )
        }
        if a == SignatureVerify && cms {
            add("ca-file", "Trust roots", "file", "Trusted CA certificates")
        }
        if a.spec().accepts("private-key")
            && (!gpg || matches!(a, Check))
            && !(cms && a == RecipientExport)
        {
            add(
                "private-key",
                "Private key",
                if gpg { "text" } else { "file" },
                if gpg {
                    "Fingerprint"
                } else {
                    "Identity or key path"
                },
            )
        }
        if a.spec().accepts("certificate") && cms {
            add("certificate", "Certificate", "file", "X.509 certificate")
        }
        if a.spec().accepts("recipient") {
            add(
                "recipient",
                "Recipient",
                if gpg { "text" } else { "file" },
                if gpg {
                    "Fingerprint or public key file"
                } else if cms {
                    "Recipient certificate"
                } else {
                    "Hybrid recipient file"
                },
            );
            if a != Check {
                add(
                    "recipient",
                    "More recipients",
                    if gpg { "text" } else { "file" },
                    "Optional additional recipient",
                )
            }
        }
        if a == RecipientSet && gpg {
            add(
                "add",
                "Retain recipients",
                "flag",
                "Add to a public-key-only message",
            )
        }
        if a.spec().accepts("passphrase-file") && gpg {
            add(
                "passphrase-file",
                "Passphrase file",
                "file",
                "Optional shared passphrase",
            )
        }
    }
    if a == MetadataBackup
        || (file && a.spec().accepts("output") && !(gpg && matches!(a, GenerateKeyPair)))
    {
        add("output", "Output", "save", "New output path")
    }
    if a == MetadataRestore {
        add("input", "Recovery copy", "file", "Original metadata backup")
    }
    if !file && a == Check && m != "apple" {
        add(
            "backup",
            "Recovery copy",
            "file",
            "Metadata backup if checking recovery",
        )
    }
    if a == ChangeKey && m == "gocryptfs" {
        add(
            "recovery-key",
            "Recovery key",
            "file",
            "Optional recovery material",
        )
    }
    if a == ChangeKey && m == "luks2" {
        add(
            "upgrade-kdf",
            "Key derivation",
            "flag",
            "Upgrade the current slot without replacing its key",
        )
    }
    if !directory && matches!(a, Create) && (luks || m == "veracrypt") {
        fields.push(select_field(
            "cipher",
            "Cipher",
            &["aes", "serpent", "twofish"],
        ))
    }
    if tab == 0 && matches!(a, Create) {
        fields.extend(crate::filesystems::initial(m));
    }
    let current = if (directory && (a == Check && matches!(m, "Automatic" | "gocryptfs")))
        || (a == Check && m == "veracrypt")
        || (m == "apple" && matches!(a, Check | MetadataDump))
    {
        true
    } else if file {
        matches!(
            a,
            Decrypt | RecipientSet | Check | RecipientExport | SignatureCreate
        ) && !(gpg && matches!(a, RecipientExport | SignatureCreate))
            && !(cms && a == RecipientExport)
    } else {
        matches!(
            a,
            Open | Mount | AddKey | RemoveKey | ChangeKey | TestKey
        )
    };
    let new = if file {
        a == Encrypt || (a == GenerateKeyPair && cms)
    } else {
        matches!(a, Create | ChangeKey | AddKey)
    };
    let keyfile =
        !(m == "veracrypt" && cfg!(target_os = "dragonfly") && matches!(a, ChangeKey | TestKey))
            && a.spec().accepts("key-file")
            && (a != Check || file || m == "veracrypt")
            && (cms
                || luks
                || matches!(m, "veracrypt" | "pefs" | "geli")
                || m == "Automatic" && (!directory || cfg!(target_os = "freebsd")));
    if file {
        if current {
            fields.push(field(
                "$current",
                "Passphrase",
                "secret",
                "Enter the current passphrase",
            ));
        }
        if new {
            fields.push(field(
                "$new",
                "New passphrase",
                "secret",
                "Enter a new passphrase",
            ));
        }
        if keyfile {
            fields.push(field("key-file", "Key file", "file", "32-byte AES key"));
        }
    } else {
        if current {
            fields.push(crate::choices::credential(
                if directory && a == ChangeKey {
                    "Passphrase"
                } else {
                    "Credential"
                },
                false,
                keyfile.then_some("key-file"),
            ));
        }
        if new {
            let label = match (directory, a, m) {
                (true, _, _) if !keyfile => "New Passphrase",
                (_, Create, _) => "Credential",
                (_, _, "veracrypt") => "New Credential",
                _ => "Additional Credential",
            };
            let file_key = if a == Create {
                "key-file"
            } else {
                "new-key-file"
            };
            fields.push(crate::choices::credential(
                label,
                true,
                keyfile.then_some(file_key),
            ));
        }
    }
    if file && matches!(a, Encrypt | Decrypt) {
        crate::choices::file_credentials(&mut fields, a, m);
    }
    if a.spec().accepts("force") && !directory {
        fields.push(field(
            "force",
            "Override",
            "flag",
            if a == Close {
                "Attempt to close a busy vault"
            } else {
                "Allow replacement of existing data"
            },
        ))
    }
    let slot_limit = match m {
        "luks1" => 7,
        "luks2" => 31,
        "geli" => 1,
        _ => 0,
    };
    for (key, label) in [("key-slot", "Key Slot"), ("new-key-slot", "New Key Slot")] {
        if slot_limit > 0 && a.spec().accepts(key) {
            fields.push(Field {
                maximum: slot_limit,
                ..field(key, label, "number", &format!("0 to {slot_limit}"))
            });
        }
    }
    if tab == 0 && fields.first().is_some_and(|f| f.key == "@source") {
        fields[0] = crate::choices::target(a);
    }
    if a == Open {
        fields.push(Field {
            checked: true,
            ..field("@dest", "Mount", "mount", "Choose or enter a mount point")
        });
    }
    fields
}

pub fn valid_number(value: &str, minimum: i32, maximum: i32) -> bool {
    if maximum > 0 {
        return value.is_empty()
            || (value.bytes().all(|c| c.is_ascii_digit())
                && value
                    .parse::<i32>()
                    .is_ok_and(|n| (minimum..=maximum).contains(&n)));
    }
    value.bytes().all(|c| c.is_ascii_digit() || c == b'.') && value.matches('.').count() <= 1
}

pub fn stepped(value: &str, minimum: i32, maximum: i32, delta: i32) -> Option<String> {
    if !valid_number(value, minimum, maximum) {
        return None;
    }
    if maximum > 0 {
        if value.is_empty() {
            return (delta > 0).then(|| minimum.to_string());
        }
        let next = value.parse::<i32>().ok()?.checked_add(delta)?;
        return (minimum..=maximum)
            .contains(&next)
            .then(|| next.to_string());
    }
    // Adjust only the integer part so repeated clicks never round a fractional size.
    let (whole, suffix) = value.split_at(value.find('.').unwrap_or(value.len()));
    let n = if whole.is_empty() {
        0u64
    } else {
        whole.parse().ok()?
    };
    let next = n.checked_add_signed(i64::from(delta))?;
    if next == 0 && !suffix.bytes().any(|c| c.is_ascii_digit() && c != b'0') {
        return None;
    }
    let suffix = if suffix == "." { "" } else { suffix };
    Some(format!("{next}{suffix}"))
}

pub fn prepare(
    action: &str,
    method: &str,
    fields: Vec<Field>,
    confirmed: bool,
) -> Result<(Vec<String>, Secrets), String> {
    if fields.iter().any(|f| f.key == "$file" && f.active < 0) {
        return Err("Choose a file credential.".into());
    }
    let fields = crate::choices::project(fields);
    let action = if action == "open" && fields.iter().any(|f| f.kind == "mount" && f.checked) {
        "mount"
    } else {
        action
    };
    let device = fields.iter().any(|f| f.kind == "device");
    let mut args = vec![action.to_owned()];
    let mut paths = vec![];
    if !matches!(method, "Automatic" | "") {
        args.extend(["--method".into(), method.into()])
    }
    let get = |key: &str| {
        fields
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.to_string())
            .filter(|v| !v.is_empty())
    };
    if action == "generatePassphrase" {
        if get("length").is_none() {
            return Err("Enter a length.".into());
        }
        if !fields
            .iter()
            .any(|f| f.kind == "flag" && !f.value.is_empty())
        {
            return Err("Select at least one character set.".into());
        }
    }
    let current = get("$current");
    let new = get("$new");
    if matches!(method, "gnupg" | "age" | "openssl")
        && ((action == "encrypt" && new.is_some())
            || (matches!(action, "decrypt" | "recipientSet" | "check") && current.is_some()))
    {
        args.push("--passphrase".into())
    }
    for f in fields {
        if f.kind == "size" && device {
            continue;
        }
        if f.kind == "device" && !Path::new(f.value.as_str()).starts_with("/dev") {
            return Err("Select a device path under /dev.".into());
        }
        if f.key == "@source" && f.alternatives.row_count() > 0 {
            if f.kind == "folder" && action == "close" {
                return Err("Select Unmount Only for a mount point.".into());
            }
            if f.kind != "device" && Path::new(f.value.as_str()).starts_with("/dev") {
                return Err("Choose Device to use a device path.".into());
            }
        }
        if f.kind == "mount" {
            if !f.checked {
                continue;
            }
            if f.value.is_empty() {
                return Err("Choose a mount point or turn off Mount.".into());
            }
        }
        if f.key == "filesystem" {
            if let Some(name) = crate::filesystems::argument(&f)? {
                args.extend(["--filesystem".to_owned(), name.to_owned()]);
            }
            continue;
        }
        if f.kind == "secret" || f.value.is_empty() || (f.kind == "select" && f.value == "Default")
        {
            continue;
        }
        let mut value = f.value.to_string();
        if f.kind == "size" {
            if value.starts_with('.') {
                value.insert(0, '0');
            }
            value.push_str(&f.unit);
        }
        if value.starts_with("~/") {
            if let Ok(home) = std::env::var("HOME") {
                value.replace_range(..1, &home);
            }
        }
        if f.key.starts_with('@') {
            paths.push(value);
            continue;
        }
        args.push(format!("--{}", f.key));
        if f.kind != "flag" {
            args.push(value)
        }
    }
    args.push("--".into());
    args.extend(paths);
    let req = Request::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
        .map_err(|e| e.message)?;
    if req.action == Create && new.is_none() && !req.has("key-file") {
        return Err("Enter a passphrase or select a key file.".into());
    }
    Ok((
        args,
        Secrets {
            current,
            new,
            confirmed,
            interactive: false,
        },
    ))
}

pub fn drop_path(paths: &[PathBuf]) -> Result<&str, String> {
    let [path] = paths else {
        return Err("Drop one regular file at a time.".into());
    };
    if !Path::new(path)
        .symlink_metadata()
        .is_ok_and(|m| m.is_file())
    {
        return Err("Drop a regular file. Directories and links are refused.".into());
    }
    path.to_str()
        .ok_or_else(|| "The file path cannot be displayed.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn open_routes_to_mount_only_when_checked() {
        let mut fields = form(Open, 0, "Automatic");
        fields[0].value = "/vault".into();
        assert!(prepare("open", "Automatic", fields.clone(), false).is_err());
        let point = fields.iter().position(|f| f.kind == "mount").unwrap();
        fields[point].value = "/view".into();
        let (args, _) = prepare("open", "Automatic", fields.clone(), false).unwrap();
        assert_eq!(args, ["mount", "--", "/vault", "/view"]);
        fields[point].checked = false;
        let (args, _) = prepare("open", "Automatic", fields, false).unwrap();
        assert_eq!(args, ["open", "--", "/vault"]);
    }

    #[test]
    fn veracrypt_is_first_for_available_vault_methods() {
        for os in ["linux", "macos", "freebsd", "openbsd", "netbsd", "dragonfly"] {
            for spec in lurker_core::actions::ACTIONS {
                let choices = methods(spec, 0, os);
                if choices.contains(&"veracrypt") {
                    assert_eq!(choices.first(), Some(&"veracrypt"), "{os} {}", spec.name);
                }
            }
        }
        assert_eq!(methods(Create.spec(), 0, "netbsd"), ["cgd"]);
    }

    #[test]
    fn vault_filesystem_choices_preserve_defaults_and_reject_unavailable_formats() {
        let method = lurker_core::actions::method_name(lurker_core::VolumeType::default_create());
        for action in [Create] {
            let mut fields = form(action, 0, method);
            let i = fields.iter().position(|f| f.key == "filesystem").unwrap();
            assert_eq!(fields[i].kind, "select");
            assert_eq!(crate::filesystems::argument(&fields[i]), Ok(None));
            for choice in fields[i].choices.clone().iter().skip(1) {
                fields[i].value = choice.clone();
                let name = crate::filesystems::argument(&fields[i]).unwrap().unwrap();
                assert_eq!(
                    lurker_core::CreateFilesystem::parse(&choice.to_ascii_lowercase())
                        .unwrap()
                        .as_str(),
                    name
                );
            }
            fields[i].value = fields[i].choices.row_data(0).unwrap();
            fields[i].reasons = strings(["Missing formatter"]);
            assert!(crate::filesystems::argument(&fields[i])
                .unwrap_err()
                .contains("Missing formatter"));
            fields[i].value = "anything".into();
            assert!(crate::filesystems::argument(&fields[i]).is_err());
            assert!(!form(action, 1, "gocryptfs")
                .iter()
                .any(|f| f.key == "filesystem"));
        }
        assert!(!form(Open, 0, method).iter().any(|f| f.key == "filesystem"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filesystem_choice_reaches_create_arguments() {
        for (action, name) in [(Create, "create")] {
            let mut fields = form(action, 0, "luks2");
            for f in &mut fields {
                if f.key == "$new" {
                    crate::choices::activate(f, 1);
                }
                f.value = match f.key.as_str() {
                    "@source" => "input".into(),
                    "@dest" => "output".into(),
                    "$new" => "fixture".into(),
                    "size" => "1".into(),
                    _ => continue,
                };
            }
            let (args, _) = prepare(name, "luks2", fields.clone(), false).unwrap();
            assert!(!args.iter().any(|arg| arg == "--filesystem"));
            fields
                .iter_mut()
                .find(|f| f.key == "filesystem")
                .unwrap()
                .value = "exFAT".into();
            let (args, _) = prepare(name, "luks2", fields, false).unwrap();
            assert!(args
                .windows(2)
                .any(|pair| pair == ["--filesystem", "exfat"]));
        }
    }

    #[test]
    fn native_fields_follow_the_selected_action_and_backend() {
        let has = |a, tab, m, key: &str| form(a, tab, m).iter().any(|f| f.key == key);
        assert!(!has(ChangeKey, 0, "luks2", "output"));
        assert!(!has(Check, 0, "apple", "backup"));
        assert!(has(Check, 0, "veracrypt", "$current"));
        assert!(!methods(MetadataRestore.spec(), 0, "linux").contains(&"veracrypt"));
        assert!(methods(TestKey.spec(), 0, "linux").contains(&"veracrypt"));
        assert_eq!(
            navigation::variants("Keys", 0, "linux", "veracrypt"),
            [ChangeKey, TestKey]
        );
        assert!(methods(ChangeKey.spec(), 0, "macos").contains(&"veracrypt"));
    }
}
