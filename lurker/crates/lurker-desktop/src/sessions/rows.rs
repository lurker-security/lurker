//! Build the menus from the same platform catalog as the sidebar. A draft
//! has no known encryption method. A live row only offers its own backend.
use crate::{logic::strings, navigation, SessionKind, SessionRow};
use lurker_core::{
    actions::Action::{self, *},
    ActiveVolume,
};
use slint::Model;

fn label(action: Action, tab: i32) -> &'static str {
    match action {
        Create => "Create",
        Open | Mount => "Open",
        Close | Unmount => "Close",
        _ => navigation::variant_title(action, tab),
    }
}

fn options(tab: i32, live: Option<&ActiveVolume>, os: &str) -> Vec<Action> {
    let mut choices = match live {
        None if tab == 0 => vec![Open],
        None => vec![Mount],
        Some(_) if tab == 1 => vec![Unmount],
        Some(v) => {
            let mut choices = Vec::new();
            if v.mountpoint.is_none() && !v.suspended {
                choices.push(Mount);
            }
            choices.push(Close);
            choices
        }
    };
    choices.extend([
        MetadataDump,
        MetadataBackup,
        MetadataRestore,
        MetadataRepair,
        AddKey,
        RemoveKey,
        ChangeKey,
        TestKey,
    ]);
    choices.retain(|a| {
        if live.is_some() && matches!(a, Mount | Unmount | Close) {
            return true;
        }
        let methods = navigation::methods(a.spec(), tab, os);
        match live {
            Some(v) if *a == TestKey && v.backend.as_deref() == Some("hdiutil") => false,
            Some(v) => methods.contains(&v.method.as_str()),
            None => !methods.is_empty(),
        }
    });
    choices
}

pub fn action(row: &SessionRow, live: Option<&ActiveVolume>, item: &str) -> Option<Action> {
    let tab = i32::from(row.kind == SessionKind::Directory);
    options(tab, live, std::env::consts::OS)
        .into_iter()
        .find(|&a| label(a, tab) == item)
}

fn kind(v: &ActiveVolume) -> SessionKind {
    if v.directory_method().is_some() {
        SessionKind::Directory
    } else if v.source().starts_with("/dev") {
        SessionKind::Device
    } else {
        SessionKind::VaultFile
    }
}

pub fn entry(kind: SessionKind, live: Option<&ActiveVolume>) -> SessionRow {
    let tab = i32::from(kind == SessionKind::Directory);
    let options = options(tab, live, std::env::consts::OS);
    let menu = |group: &str| {
        strings(
            options
                .iter()
                .filter(|a| a.spec().group == group)
                .map(|&a| label(a, tab)),
        )
    };
    let mut row = SessionRow {
        kind,
        actions: menu("Core"),
        keys: menu("Keys"),
        metadata: menu("Metadata"),
        ..Default::default()
    };
    if let Some(v) = live {
        row.live = true;
        row.observations = super::details::observations(v);
        row.mounted = v.mountpoint.is_some();
        row.suspended = v.suspended;
        row.state = v.state().into();
        row.method = navigation::method_label(&v.method).into();
        row.source = v.source().to_string_lossy().as_ref().into();
        if let Some(path) = &v.mountpoint {
            row.point = path.to_string_lossy().as_ref().into();
        }
    }
    row
}

pub fn empty(row: &SessionRow) -> bool {
    !row.live && row.source.is_empty() && row.point.is_empty()
}

pub fn merge(live: &[ActiveVolume], old: &slint::ModelRc<SessionRow>) -> Vec<SessionRow> {
    let previous: Vec<_> = old.iter().collect();
    let mut rows: Vec<_> = live
        .iter()
        .map(|v| {
            let mut row = entry(kind(v), Some(v));
            if !row.mounted {
                if let Some(draft) = previous
                    .iter()
                    .find(|r| !r.mounted && row.kind == r.kind && row.source == r.source)
                {
                    row.point = draft.point.clone();
                }
            }
            row
        })
        .collect();
    rows.extend(previous.into_iter().filter(|row| {
        !row.live
            && !live.iter().any(|v| {
                v.source() == std::path::Path::new(row.source.as_str()) && kind(v) == row.kind
            })
    }));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use lurker_core::PrivilegeMode;
    #[test]
    fn menus_follow_backend_and_state() {
        let mut v: ActiveVolume = serde_json::from_value(serde_json::json!({
            "mapper_name":"example","mapper_path":"/example","method":"luks2",
            "privilege_mode":"privileged","backend":"cryptsetup"
        }))
        .unwrap();
        let core = |v: &ActiveVolume| {
            options(0, Some(v), "linux")
                .into_iter()
                .filter(|a| a.spec().group == "Core")
                .collect::<Vec<_>>()
        };
        let draft = options(0, None, "linux").into_iter()
            .filter(|a| a.spec().group == "Core").collect::<Vec<_>>();
        assert_eq!(draft, [Open]);
        let draft_row = entry(SessionKind::VaultFile, None);
        assert_eq!(action(&draft_row, None, "Open"), Some(Open));
        let directory_row = entry(SessionKind::Directory, None);
        assert_eq!(directory_row.actions.iter().collect::<Vec<_>>(), ["Open"]);
        assert_eq!(action(&directory_row, None, "Open"), Some(Mount));
        let open_row = entry(SessionKind::VaultFile, Some(&v));
        assert_eq!(open_row.actions.iter().collect::<Vec<_>>(), ["Open", "Close"]);
        assert_eq!(action(&open_row, Some(&v), "Open"), Some(Mount));
        assert_eq!(action(&open_row, Some(&v), "Close"), Some(Close));
        assert!(!options(1, None, "linux").contains(&Create));
        assert_eq!(core(&v), [Mount, Close]);
        v.mountpoint = Some("/mount".into());
        assert_eq!(core(&v), [Close]);
        v.suspended = true;
        assert_eq!(core(&v), [Close]);
        v.suspended = false;
        v.privilege_mode = PrivilegeMode::Unprivileged;
        assert_eq!(core(&v), [Close]);
        v.method = "veracrypt".into();
        let keys = |v: &ActiveVolume, tab: i32, os| {
            options(tab, Some(v), os)
                .into_iter()
                .filter(|a| a.spec().group == "Keys")
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&v, 0, "linux"), [ChangeKey, TestKey]);
        v.method = "gocryptfs".into();
        let directory_row = entry(SessionKind::Directory, Some(&v));
        assert_eq!(directory_row.actions.iter().collect::<Vec<_>>(), ["Close"]);
        assert_eq!(action(&directory_row, Some(&v), "Close"), Some(Unmount));
        assert_eq!(
            options(1, Some(&v), "linux"),
            [
                Unmount,
                MetadataDump,
                MetadataBackup,
                MetadataRestore,
                ChangeKey
            ]
        );
        v.method = "cryfs".into();
        assert!(keys(&v, 1, "linux").is_empty());
        v.method = "pefs".into();
        assert_eq!(keys(&v, 1, "freebsd"), [TestKey]);
    }
}
