//! Desktop pages are views on the shared action catalog.
use crate::{logic::model, shredder, Entry, MainWindow};
use lurker_core::actions::{
    on_platform, volume_type,
    Action::{self, *},
    Spec, ACTIONS,
};
use slint::Image;

fn category(method: &str) -> i32 {
    match volume_type(method) {
        None => 2,
        Some(v) if v.is_directory() => 1,
        _ => 0,
    }
}
pub fn methods(spec: &Spec, tab: i32, os: &str) -> Vec<&'static str> {
    let mut result = spec
        .methods
        .split_whitespace()
        .filter(|m| category(m) == tab && on_platform(m, os))
        .filter(|&m| match (m, spec.action) {
            ("veracrypt", MetadataBackup | MetadataRestore) => false,
            ("veracrypt", TestKey) => matches!(os, "linux" | "dragonfly"),
            ("veracrypt", Check) => os == "linux",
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
    let preferred = if tab == 0 && result.contains(&"veracrypt") {
        lurker_core::VolumeType::Veracrypt
    } else {
        lurker_core::VolumeType::default_create_for(os)
    };
    if let Some(i) = result
        .iter()
        .position(|m| volume_type(m) == Some(preferred))
    {
        let method = result.remove(i);
        result.insert(0, method);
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
    let mut pages = Vec::new();
    if tab < 2 {
        pages.push(Session.spec());
    }
    for spec in ACTIONS {
        match spec.action {
            Session | GeneratePassphrase | GenerateKeyFile | GenerateKeyPair | Benchmark
            | Check => continue,
            Mount | Unmount if tab == 0 => continue,
            TestKey if tab == 1 => continue,
            _ => (),
        }
        if methods(spec, tab, os).is_empty() {
            continue;
        }
        if matches!(spec.group, "Keys" | "Metadata")
            && pages.iter().any(|page| page.group == spec.group)
        {
            continue;
        }
        pages.push(spec);
    }
    pages
}

pub fn variants(group: &str, tab: i32, os: &str, method: &str) -> Vec<Action> {
    ACTIONS
        .iter()
        .filter(|spec| spec.group == group)
        .filter(|spec| !(tab == 1 && spec.action == TestKey))
        .filter(|spec| {
            let choices = methods(spec, tab, os);
            if method.is_empty() {
                !choices.is_empty()
            } else {
                choices.contains(&method)
            }
        })
        .map(|spec| spec.action)
        .collect()
}

pub fn variant_title(action: Action, tab: i32) -> &'static str {
    match action {
        AddKey => "Add Key",
        ChangeKey if tab == 1 => "Change Key",
        ChangeKey => "Replace Key",
        RemoveKey => "Remove Key",
        TestKey => "Test Key",
        MetadataDump => "Information",
        MetadataBackup => "Backup",
        MetadataRestore => "Restore",
        MetadataRepair => "Repair",
        _ => action.spec().name,
    }
}

pub fn method_label(method: &str) -> &str {
    match method {
        "Automatic" => "Auto",
        "luks2" => "LUKS2",
        "luks1" => "LUKS1",
        "veracrypt" => "VeraCrypt",
        "apple" => "Apple Encryption",
        "geli" => "GELI",
        "cgd" => "CGD",
        "softraid" => "softraid",
        "raid1c" => "RAID1C",
        "cryfs" => "CryFS",
        "cryptomator" => "Cryptomator",
        "pefs" => "PEFS",
        "gnupg" => "GnuPG",
        "openssl" => "OpenSSL CMS",
        _ => method,
    }
}

pub fn title(a: Action) -> String {
    match a {
        Session => return "Sessions".into(),
        Open | Mount => return "Open".into(),
        Close | Unmount => return "Close".into(),
        _ => (),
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
        Create => svg!("plus"),
        AddKey | RemoveKey | TestKey | ChangeKey => svg!("key"),
        Open | Decrypt => svg!("lock-open"),
        Close | Encrypt => svg!("lock"),
        Mount => svg!("drive"),
        Unmount => svg!("eject"),
        Session => svg!("sessions"),
        MetadataDump | MetadataBackup | MetadataRestore | MetadataRepair => svg!("info"),
        Check | SignatureVerify => svg!("check"),
        GeneratePassphrase | GenerateKeyFile | GenerateKeyPair => svg!("dice"),
        SignatureCreate => {
            svg!("shield")
        }
        RecipientExport => svg!("copy"),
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
            let label = if tab != 2 || s.group == group {
                String::new()
            } else {
                group = s.group;
                group.to_owned()
            };
            Entry {
                group: label.into(),
                name: s.name.into(),
                title: match s.action {
                    _ if matches!(s.group, "Keys" | "Metadata") => s.group.into(),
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
        window.invoke_choose_action(name)
    }
}
