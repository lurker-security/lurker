use crate::{shredder, Entry, Field, MainWindow};
use lurker_core::actions::{
    on_platform, volume_type,
    Action::{self, *},
    Request, Secrets, Spec, ACTIONS,
};
use slint::{ComponentHandle, Image, Model, ModelRc, SharedString, VecModel};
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
fn category(method: &str) -> i32 {
    match volume_type(method) {
        None => 2,
        Some(v) if v.is_directory() => 1,
        _ => 0,
    }
}
fn methods(spec: &Spec, tab: i32, os: &str) -> Vec<&'static str> {
    let mut result = spec
        .methods
        .split_whitespace()
        .filter(|m| category(m) == tab && on_platform(m, os))
        .filter(|&m| match (m, spec.action) {
            // Native console prompts cannot safely be filled by a GUI worker.
            ("veracrypt", ChangeKey | MetadataBackup | MetadataRestore) => false,
            ("veracrypt", TestKey | Check) => os == "linux",
            ("veracrypt", MetadataDump) => os != "dragonfly",
            ("luks1", _) if os == "dragonfly" => matches!(
                spec.action,
                Create
                    | Open
                    | Mount
                    | Close
                    | Unmount
                    | Session
                    | GenerateKeyFile
                    | GeneratePassphrase
                    | Benchmark
            ),
            _ => true,
        })
        .collect::<Vec<_>>();
    let preferred = lurker_core::VolumeType::default_create_for(os);
    if let Some(i) = result
        .iter()
        .position(|m| volume_type(m) == Some(preferred))
    {
        result.swap(0, i)
    }
    result
}
pub const UTILITIES: i32 = 3;

pub fn actions(tab: i32, os: &str) -> Vec<&'static Spec> {
    if tab == UTILITIES {
        return [Scramble, Shred, GeneratePassphrase, Benchmark, Check]
            .into_iter()
            .map(Action::spec)
            .collect();
    }
    ACTIONS
        .iter()
        .filter(|s| {
            if matches!(
                s.action,
                GeneratePassphrase | GenerateKeyFile | GenerateKeyPair | Benchmark | Check
            ) {
                return false;
            }
            !(tab != 2 && matches!(s.action, Encrypt | Decrypt) || methods(s, tab, os).is_empty())
        })
        .collect()
}
fn title(a: Action) -> String {
    if a == Session {
        return "Sessions".into();
    }
    let mut label = String::new();
    for (i, c) in a.spec().name.chars().enumerate() {
        if i == 0 {
            label.push(c.to_ascii_uppercase())
        } else {
            if c.is_uppercase() {
                label.push(' ')
            }
            label.push(c.to_ascii_lowercase())
        }
    }
    label
}
fn icon(a: Action) -> Image {
    macro_rules! svg {
        ($name:literal) => {
            include_bytes!(concat!("../ui/icons/", $name, ".svg")).as_slice()
        };
    }
    Image::load_from_svg_data(match a {
        Scramble => svg!("dice"),
        Shred => svg!("shredder"),
        Create | AddKey => svg!("plus"),
        Open | Decrypt => svg!("lock-open"),
        Close | Encrypt => svg!("lock"),
        Mount => svg!("drive"),
        Unmount | RemoveKey => svg!("eject"),
        Session => svg!("terminal"),
        MetadataDump => svg!("info"),
        MetadataRestore | Resume | ChangeKey => svg!("refresh"),
        Check | SignatureVerify | TestKey => svg!("check"),
        GeneratePassphrase | GenerateKeyFile | GenerateKeyPair => svg!("dice"),
        SignatureCreate => {
            svg!("shield")
        }
        MetadataBackup | RecipientExport => svg!("copy"),
        _ => svg!("key"),
    })
    .unwrap_or_default()
}
pub fn switch(window: &MainWindow, tab: i32) {
    shredder::clear(window);
    window.set_tab(tab);
    let mut group = "";
    let entries = actions(tab, std::env::consts::OS)
        .into_iter()
        .map(|s| {
            let label = if tab == UTILITIES || s.group == group {
                String::new()
            } else {
                group = s.group;
                group.to_owned()
            };
            Entry {
                group: label.into(),
                name: s.name.into(),
                title: match s.action {
                    GeneratePassphrase => "Generate".into(),
                    Shred => "Shredder".into(),
                    _ => title(s.action).into(),
                },
                icon: icon(s.action),
            }
        })
        .collect::<Vec<_>>();
    let first = entries.first().map(|s| s.name.clone());
    window.set_actions(model(entries));
    if let Some(name) = first {
        select(window, &name, None)
    }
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
        _ => window.get_tab(),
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
    let mut options = methods(spec, tab, os);
    if action == Session || !spec.accepts("method") {
        options.clear()
    } else if matches!(
        action,
        Open | Mount | Close | Unmount | MetadataDump | Decrypt | Check
    ) && tab != 2
    {
        options.insert(0, "Automatic")
    }
    let method = choice.or_else(|| options.first().copied()).unwrap_or("");
    let noun = ["vault", "directory", "file", "file"][tab as usize];
    let heading = match action {
        Create | Mount | Unmount | Open | Close | Encrypt | Decrypt => {
            format!("{} {noun}", title(action))
        }
        _ => title(action),
    };
    let description = match (action, tab) {
        (Create, 0) => "Initialize a new encrypted container or a dedicated device.",
        (Create, 1) => "Initialize an empty encrypted directory. Mount it to add files.",
        (Encrypt, 2) => "Write an encrypted copy and leave the original file intact.",
        (Decrypt, 2) => "Write a separate plaintext file using one matching credential.",
        (Mount, _) => "Unlock the source and expose its contents at a mountpoint.",
        (ChangeKey | MetadataBackup | MetadataRestore, 0) if os != "netbsd" => {
            "For VeraCrypt, run this action in a terminal to answer its native prompts."
        }
        (Session, _) => "View open vaults and mounted directories.",
        (GeneratePassphrase, _) => "Choose a length and the characters to include.",
        _ => spec.purpose,
    };
    window.set_heading(heading.into());
    window.set_group(spec.group.to_owned().into());
    window.set_description(description.into());
    if choice.is_none() || window.get_action() != name {
        window.set_requested_mode("".into());
    }
    window.set_action(name.into());
    if choice.is_none() {
        window.set_method_reasons(Default::default());
    }
    if !options.is_empty() && choice.is_none() {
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
    let choices: &[&str] = match (action, tab, method) {
        (Encrypt, 2, "age") => &["Passphrase", "Recipient"],
        (Decrypt, 2, "age") => &["Passphrase", "Private key"],
        (Encrypt, 2, "gnupg") => &["Recipient", "Passphrase", "Passphrase file", "Combined"],
        (Decrypt, 2, "gnupg") => &["Keyring", "Passphrase", "Passphrase file"],
        (Encrypt, 2, "openssl") => &["Recipient", "Passphrase", "Key file", "Combined"],
        (Decrypt, 2, "openssl") => &["Private key", "Passphrase", "Key file"],
        (Create | Mount | Open | TestKey | Resume, _, _)
            if fields.iter().any(|f| f.key == "key-file") =>
        {
            &["Passphrase", "Key file"]
        }
        _ => &[],
    };
    let auth = choices.first().copied().unwrap_or("");
    window.set_credentials(strings(choices.iter().copied()));
    window.set_auth(auth.into());
    if choice.is_some() {
        let old = window.get_fields();
        for field in fields
            .iter_mut()
            .filter(|f| matches!(f.key.as_str(), "@source" | "@dest" | "filesystem"))
        {
            if let Some(v) = old.iter().find(|f| f.key == field.key) {
                if field.key != "filesystem" || field.choices.iter().any(|name| name == v.value) {
                    field.value = v.value;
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
    window.set_device_picker(os == "linux" && tab == 0 && matches!(action, Create | Mount | Open));
    apply_fields(window, fields, auth);
}

pub fn set_auth(window: &MainWindow, auth: &str) {
    let a = Action::parse(&window.get_action()).unwrap();
    let mut fields = form(a, window.get_tab(), &window.get_method());
    let was_advanced = window.get_advanced();
    let mut refresh_filesystem = false;
    for field in fields.iter_mut().filter(|f| {
        matches!(
            f.key.as_str(),
            "@source" | "@dest" | "size" | "filesystem" | "cipher"
        )
    }) {
        if let Some(old) = window.get_fields().iter().find(|f| f.key == field.key) {
            if field.key == "filesystem" {
                refresh_filesystem = old.reasons.row_count() > 0;
            }
            field.value = old.value
        }
    }
    window.set_auth(auth.into());
    apply_fields(window, fields, auth);
    if refresh_filesystem {
        crate::filesystems::refresh(window, true);
        window.set_advanced(was_advanced);
    }
}

fn apply_fields(window: &MainWindow, mut fields: Vec<Field>, auth: &str) {
    if !matches!(auth, "" | "Combined") {
        fields.retain(|f| match f.key.as_str() {
            "$current" | "$new" | "$confirm" => auth == "Passphrase",
            "recipient" => auth == "Recipient",
            "private-key" | "certificate" => auth == "Private key",
            "key-file" => auth == "Key file",
            "passphrase-file" => auth == "Passphrase file",
            _ => true,
        });
    }
    let advanced = |field: &Field| {
        matches!(
            field.key.as_str(),
            "filesystem" | "cipher" | "force" | "tag" | "degraded"
        )
    };
    fields.sort_by_key(advanced);
    window.set_basic_count(fields.iter().take_while(|f| !advanced(f)).count() as i32);
    window.set_advanced(false);
    window.set_filesystem_revision(window.get_filesystem_revision().wrapping_add(1));
    window.set_filesystem_device(false);
    window.set_fields(model(fields));
    crate::modes::refresh(window);
}
fn field(key: &str, label: &str, kind: &str, hint: &str) -> Field {
    Field {
        key: key.into(),
        label: label.into(),
        kind: kind.into(),
        hint: hint.into(),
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
fn form(a: Action, tab: i32, m: &str) -> Vec<Field> {
    if matches!(a, Scramble | Shred | Session) {
        return Vec::new();
    }
    if a == GeneratePassphrase {
        let mut length = field("length", "Length", "number", "1–4096 characters");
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
            Unmount | Suspend | Resume => ("Target", "text", "Source, mapping or mountpoint"),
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
                "Mountpoint",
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
        add("size", "Size", "text", "e.g. 4GiB or 512MiB for a file")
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
    for (key, label) in [("key-slot", "Key slot"), ("new-key-slot", "New slot")] {
        if a.spec().accepts(key) && (luks || m == "geli") {
            add(
                key,
                label,
                "text",
                if m == "luks1" {
                    "0 to 7"
                } else if luks {
                    "0 to 31"
                } else {
                    "0 or 1"
                },
            )
        }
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
            Open | Mount | Resume | AddKey | RemoveKey | ChangeKey | TestKey
        )
    };
    let new = if file {
        a == Encrypt || (a == GenerateKeyPair && cms)
    } else {
        matches!(a, Create | ChangeKey | AddKey)
    };
    if current {
        fields.push(field(
            "$current",
            "Passphrase",
            "secret",
            "Enter the current passphrase",
        ))
    }
    if new {
        fields.push(field(
            "$new",
            "New passphrase",
            "secret",
            "Enter a new passphrase",
        ));
        fields.push(field(
            "$confirm",
            "Confirm",
            "secret",
            "Repeat the new passphrase",
        ));
    }
    if a.spec().accepts("key-file")
        && (a != Check || file || m == "veracrypt")
        && (cms || luks || matches!(m, "veracrypt" | "Automatic" | "pefs" | "geli"))
    {
        fields.push(field(
            "key-file",
            "Key file",
            "file",
            if cms {
                "32-byte AES key"
            } else {
                "Optional alternative to a passphrase"
            },
        ))
    }
    if a.spec().accepts("new-key-file") && (luks || matches!(m, "veracrypt" | "pefs" | "geli")) {
        fields.push(field(
            "new-key-file",
            "New key file",
            "file",
            "Optional replacement credential",
        ))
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
    fields
}

pub fn prepare(
    action: &str,
    method: &str,
    fields: Vec<Field>,
    confirmed: bool,
) -> Result<(Vec<String>, Secrets), String> {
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
    if new != get("$confirm") {
        return Err("Passphrases do not match.".into());
    }
    if matches!(method, "gnupg" | "age" | "openssl")
        && ((action == "encrypt" && new.is_some())
            || (matches!(action, "decrypt" | "recipientSet" | "check") && current.is_some()))
    {
        args.push("--passphrase".into())
    }
    for f in fields {
        if f.key == "filesystem" {
            if let Some(name) = crate::filesystems::argument(&f)? {
                args.extend(["--filesystem".to_owned(), name.to_owned()]);
            }
            continue;
        }
        let mut value = f.value.to_string();
        if f.kind == "secret" || value.is_empty() || (f.kind == "select" && value == "Default") {
            continue;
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
    fn initial_vault_matches_each_hosts_native_cli_default() {
        for (os, method) in [
            ("linux", "luks2"),
            ("macos", "apple"),
            ("freebsd", "geli"),
            ("netbsd", "cgd"),
            ("openbsd", "softraid"),
            ("dragonfly", "luks1"),
        ] {
            assert_eq!(methods(Create.spec(), 0, os).first(), Some(&method), "{os}");
        }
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
                f.value = match f.key.as_str() {
                    "@source" => "input".into(),
                    "@dest" => "output".into(),
                    "$new" | "$confirm" => "fixture".into(),
                    "size" => "1GiB".into(),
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
    }
}
