//! Filesystem selector for the destination of Create and Migrate Encryption.
use crate::{logic, Field, MainWindow};
use lurker_core::{actions::volume_type, CreateFilesystem as Fs, SourceKind, VolumeType};
use slint::{ComponentHandle, Model};
use std::path::Path;

fn label(fs: Fs) -> &'static str {
    match fs {
        Fs::Btrfs => "Btrfs",
        Fs::Ext4 => "ext4",
        Fs::Xfs => "XFS",
        Fs::Ntfs => "NTFS",
        Fs::Exfat => "exFAT",
        Fs::Fat32 => "FAT32",
        Fs::Zfs => "ZFS",
        Fs::Apfs => "APFS",
        Fs::Hammer2 => "HAMMER2",
        Fs::Ufs1 if cfg!(any(target_os = "openbsd", target_os = "netbsd")) => "FFS1",
        Fs::Ufs2 if cfg!(any(target_os = "openbsd", target_os = "netbsd")) => "FFS2",
        Fs::Ufs1 => "UFS1",
        Fs::Ufs2 => "UFS2",
    }
}

fn options(method: VolumeType, target: SourceKind, previous: &str) -> Field {
    let formats = Fs::for_vault(std::env::consts::OS, method, target);
    let choices = logic::strings(formats.into_iter().map(label));
    let value = choices
        .iter()
        .find(|s| s == previous)
        .or_else(|| choices.row_data(0))
        .unwrap_or_else(|| "No compatible filesystem".into());
    Field {
        key: "filesystem".into(),
        label: "Filesystem".into(),
        kind: "select".into(),
        choices,
        value,
        ..Default::default()
    }
}

pub fn initial(method: &str) -> Option<Field> {
    let method = volume_type(method)?;
    Some(options(method, SourceKind::File, ""))
}

// Only a device path changes the offered routes. Never probe the supplied
// path, read a header or enumerate devices while editing the form.
fn destination(window: &MainWindow) -> SourceKind {
    if window.get_action() == "create"
        && window
            .get_fields()
            .iter()
            .any(|f| f.key == "@source" && Path::new(f.value.as_str()).starts_with("/dev"))
    {
        SourceKind::Block
    } else {
        SourceKind::File
    }
}

pub fn refresh(window: &MainWindow, force: bool) {
    let fields = window.get_fields();
    let Some((index, previous)) = fields
        .iter()
        .enumerate()
        .find(|(_, f)| f.key == "filesystem")
    else {
        return;
    };
    let Some(method) = volume_type(&window.get_method()) else {
        return;
    };
    let target = destination(window);
    let device = target == SourceKind::Block;
    if !force
        && (device == window.get_filesystem_device()
            || !window.get_advanced() && previous.reasons.row_count() == 0)
    {
        return;
    }
    let revision = window.get_filesystem_revision().wrapping_add(1);
    window.set_filesystem_revision(revision);
    window.set_filesystem_device(device);
    let mut pending = options(method, target, &previous.value);
    pending.reasons = logic::strings(pending.choices.iter().map(|_| "Checking…"));
    fields.set_row_data(index, pending);

    let mode = lurker_core::PrivilegeMode::parse(&window.get_requested_mode());
    let weak = window.as_weak();
    std::thread::spawn(move || {
        let results = Fs::vault_choices_for_mode(method, target, mode);
        let _ = weak.upgrade_in_event_loop(move |window| {
            // Action, method or destination may have changed during the check.
            if revision != window.get_filesystem_revision() {
                return;
            }
            let fields = window.get_fields();
            if let Some(mut field) = fields.row_data(index) {
                field.reasons = logic::model(
                    results
                        .into_iter()
                        .map(|(_, reason)| reason.unwrap_or_default().into())
                        .collect(),
                );
                fields.set_row_data(index, field);
            }
        });
    });
}

pub fn argument(field: &Field) -> Result<Option<&'static str>, String> {
    let index = field
        .choices
        .iter()
        .position(|s| s == field.value)
        .ok_or("Choose a compatible vault destination and filesystem.")?;
    if let Some(reason) = field.reasons.row_data(index).filter(|s| !s.is_empty()) {
        if reason == "Checking…" {
            return Err("Checking filesystem availability. Try again in a moment.".into());
        }
        return Err(format!(
            "{} is unavailable. {reason}. Check Advanced options.",
            field.value
        ));
    }
    // The first row displays the actual native default. Preserve omission
    // of --filesystem, including native adapters with a distinct default path.
    if index == 0 {
        return Ok(None);
    }
    Fs::parse(&field.value.to_ascii_lowercase())
        .map(|fs| Some(fs.as_str()))
        .ok_or_else(|| "Choose a supported filesystem.".into())
}
