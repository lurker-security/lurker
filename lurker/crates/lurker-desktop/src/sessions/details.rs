//! Session inspection uses the same read-only action as the Metadata form.
//! Never inspect draft paths or infer a live volume's profile from create defaults.
use super::{model, rows};
use crate::{Detail, MainWindow, SessionRow};
use lurker_core::{
    actions::{Action, Secrets},
    ActiveVolume,
};
use serde_json::Value;
use slint::ComponentHandle;

fn field(label: &str, value: &str) -> Detail {
    Detail {
        label: label.into(),
        value: value.into(),
    }
}

pub fn observations(v: &ActiveVolume) -> slint::ModelRc<Detail> {
    let mut facts = Vec::new();
    if !v.mapper_path.as_os_str().is_empty() && v.mapper_path != v.source() {
        facts.push(field("Mapping", &v.mapper_path.to_string_lossy()));
    }
    if let Some(fs) = &v.filesystem_type {
        facts.push(field("Filesystem", fs));
    }
    if let Some(backend) = &v.backend {
        facts.push(field("Backend", backend));
    }
    facts.push(field("Mode", v.privilege_mode.as_str()));
    facts.push(field(
        "Access",
        if v.readonly {
            "Read-only"
        } else {
            "Read and write"
        },
    ));
    model(facts)
}

fn slot_fields(report: &Value) -> Vec<Detail> {
    let mut fields = Vec::new();
    if let Some(slots) = report["keyslots"].as_array() {
        let mut inactive = 0;
        for slot in slots {
            let (Some(id), Some(state)) = (slot["id"].as_u64(), slot["state"].as_str()) else {
                continue;
            };
            if state == "inactive" {
                inactive += 1;
                continue;
            }
            let mut parts = vec![state.to_owned()];
            if let Some(kdf) = slot["kdf"].as_str() {
                parts.push(kdf.into());
            }
            for (key, unit) in [
                ("iterations", "iterations"),
                ("memory", "KiB"),
                ("time", "passes"),
            ] {
                if let Some(n) = slot[key].as_u64() {
                    parts.push(format!("{n} {unit}"));
                }
            }
            fields.push(field(&format!("Slot {id}"), &parts.join(" · ")));
        }
        fields.push(field("Inactive", &format!("{inactive} of {}", slots.len())));
    } else if report["method"] == "geli" {
        if let Some(mask) = report["keys"]
            .as_str()
            .and_then(|s| s.strip_prefix("0x"))
            .and_then(|s| u8::from_str_radix(s, 16).ok())
        {
            for id in 0..2 {
                fields.push(field(
                    &format!("Slot {id}"),
                    if mask & (1 << id) != 0 {
                        "active"
                    } else {
                        "inactive"
                    },
                ));
            }
        }
    }
    fields
}

fn metadata_fields(report: &Value) -> Vec<Detail> {
    let mut fields = Vec::new();
    for (key, label) in [
        ("uuid", "UUID"),
        ("cipher", "Cipher"),
        ("version", "Version"),
        ("format", "Format"),
        ("config", "Configuration"),
        ("profile", "Profile"),
        ("scryptN", "scrypt N"),
        ("scryptCostParam", "scrypt cost"),
        ("algorithm", "Algorithm"),
        ("iv-method", "IV method"),
        ("keylength", "Key length"),
        ("verify_method", "Verification"),
        ("keygen", "Key generation"),
        ("ealgo", "Encryption"),
        ("aalgo", "Authentication"),
        ("keylen", "Key length"),
        ("flags", "Flags"),
        ("provsize", "Provider size"),
        ("sectorsize", "Sector size"),
        ("iterations", "Iterations"),
        ("bytes", "Metadata bytes"),
        ("verified", "Verified"),
        ("properties", "Volume properties"),
        ("details", "Volume information"),
    ] {
        let value = &report[key];
        if !value.is_null() {
            let text = value
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| value.to_string());
            if !text.is_empty() {
                fields.push(field(label, &text));
            }
        }
    }
    if let Some(features) = report["features"].as_array() {
        let names = features
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if !names.is_empty() {
            fields.push(field("Features", &names.join(", ")));
        }
    }
    fields
}

fn inspect(v: &ActiveVolume) -> Result<String, String> {
    let source = v
        .source()
        .to_str()
        .ok_or("Cannot display this source path.")?;
    if !v.source().is_absolute() || !v.source().try_exists().map_err(|e| e.to_string())? {
        return Err("The session source is unavailable.".into());
    }
    if v.method == "geli" && v.source().is_file() {
        return Err("Close this GELI image before reading its header.".into());
    }
    crate::execute(
        vec![
            Action::MetadataDump.spec().name.into(),
            "--method".into(),
            v.method.clone(),
            "--json".into(),
            "--".into(),
            source.into(),
        ],
        Secrets::default(),
    )
    .map_err(|e| e.message)
}

pub fn display(w: &MainWindow, result: Result<String, String>) {
    let report = result.and_then(|s| {
        serde_json::from_str::<Value>(&s).map_err(|_| "Cannot read the metadata report.".to_owned())
    });
    match report {
        Ok(report) => {
            w.set_inspection_status("".into());
            w.set_metadata_fields(model(metadata_fields(&report)));
            w.set_slot_fields(model(slot_fields(&report)));
        }
        Err(error) => w.set_inspection_status(error.into()),
    }
}

pub fn close(w: &MainWindow) {
    w.set_detail_index(-1);
    w.set_inspection_revision(w.get_inspection_revision().wrapping_add(1));
    w.set_metadata_fields(Default::default());
    w.set_slot_fields(Default::default());
    w.set_inspection_status("".into());
}

pub fn open(w: &MainWindow, index: i32, row: &SessionRow, live: Option<&ActiveVolume>) {
    close(w);
    w.set_detail_index(index);
    let Some(v) = live else { return };
    if rows::action(row, live, "Information") != Some(Action::MetadataDump) {
        w.set_inspection_status("This method has no metadata report on this host.".into());
        return;
    }
    if v.backend.as_deref() == Some("hdiutil") {
        w.set_inspection_status("Choose Information to unlock the image metadata.".into());
        return;
    }
    w.set_inspection_status("Reading metadata…".into());
    let revision = w.get_inspection_revision();
    let weak = w.as_weak();
    let volume = v.clone();
    std::thread::spawn(move || {
        let result = inspect(&volume);
        let _ = weak.upgrade_in_event_loop(move |w| {
            if w.get_inspection_revision() == revision && w.get_detail_index() == index {
                display(&w, result);
            }
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn public_metadata_and_key_slots_follow_the_backend() {
        let luks = serde_json::json!({"method":"luks2","cipher":"aes-xts-plain64","keyslots":[
            {"id":0,"state":"active","kdf":"argon2id","memory":4096,"time":4},
            {"id":1,"state":"unbound"},{"id":2,"state":"inactive"}
        ]});
        assert_eq!(metadata_fields(&luks)[0].value, "aes-xts-plain64");
        let slots = slot_fields(&luks);
        assert_eq!(slots[0].value, "active · argon2id · 4096 KiB · 4 passes");
        assert_eq!(slots[1].value, "unbound");
        assert_eq!(slots[2].value, "1 of 3");
        let geli = serde_json::json!({"method":"geli","keys":"0x02"});
        assert_eq!(slot_fields(&geli)[0].value, "inactive");
        assert_eq!(slot_fields(&geli)[1].value, "active");
        let folder = serde_json::json!({"method":"gocryptfs","scryptN":65536,"features":["HKDF"],"EncryptedKey":"hidden"});
        assert_eq!(metadata_fields(&folder).len(), 2);
        assert!(slot_fields(&folder).is_empty());
    }
}
