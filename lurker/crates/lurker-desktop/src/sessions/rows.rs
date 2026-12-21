//! Build the menus from the same platform catalog as the sidebar. A draft
//! has no known encryption method. A live row only offers its own backend.
use crate::{logic::strings, navigation, SessionRow};
use lurker_core::{
    actions::Action::{self, *},
    ActiveVolume, PrivilegeMode,
};
use slint::Model;

fn label(action: Action, tab: i32) -> &'static str {
    match action {
        Create => "Create",
        Open => "Open",
        Mount => "Mount",
        Suspend => "Suspend",
        Resume => "Resume",
        Unmount => "Unmount",
        Close => "Close",
        _ => navigation::variant_title(action, tab),
    }
}

fn options(tab: i32, live: Option<&ActiveVolume>, os: &str) -> Vec<Action> {
    let mut choices = match live {
        None if tab == 0 => vec![Open, Create],
        None => vec![Mount, Create],
        Some(v) if tab == 1 => vec![if v.mountpoint.is_some() {
            Unmount
        } else {
            Close
        }],
        Some(v) => {
            let mut choices = Vec::new();
            if v.mountpoint.is_none() && !v.suspended {
                choices.push(Mount);
            }
            if v.privilege_mode == PrivilegeMode::Privileged {
                choices.push(if v.suspended { Resume } else { Suspend });
            }
            if v.mountpoint.is_some() {
                choices.push(Unmount);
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
            Some(v) => methods.contains(&v.method.as_str()),
            None => !methods.is_empty(),
        }
    });
    choices
}

pub fn action(row: &SessionRow, live: Option<&ActiveVolume>, item: &str) -> Option<Action> {
    let tab = i32::from(!row.vault);
    options(tab, live, std::env::consts::OS)
        .into_iter()
        .find(|&a| label(a, tab) == item)
}

pub fn entry(vault: bool, live: Option<&ActiveVolume>) -> SessionRow {
    let tab = i32::from(!vault);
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
        vault,
        actions: menu("Core"),
        keys: menu("Keys"),
        metadata: menu("Metadata"),
        ..Default::default()
    };
    if let Some(v) = live {
        row.live = true;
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

pub fn details(row: &SessionRow, live: Option<&ActiveVolume>) -> String {
    let path = |s: &slint::SharedString| {
        if s.is_empty() {
            "—".to_owned()
        } else {
            s.to_string()
        }
    };
    let kind = if row.vault { "Vault" } else { "Directory" };
    let details = format!(
        "{kind}    {}\nSource    {}\nMount Point    {}",
        live.map_or("Draft", ActiveVolume::state),
        path(&row.source),
        path(&row.point)
    );
    let Some(v) = live else { return details };
    format!("{details}\nMethod    {}\nMapping    {}\nFilesystem    {}\nBackend    {}\nMode    {}\nAccess    {}",
        row.method, v.mapper_path.display(), v.filesystem_type.as_deref().unwrap_or("—"),
        v.backend.as_deref().unwrap_or("—"), v.privilege_mode.as_str(),
        if v.readonly { "Read-only" } else { "Read and write" })
}

pub fn empty(row: &SessionRow) -> bool {
    !row.live && row.source.is_empty() && row.point.is_empty()
}

pub fn merge(live: &[ActiveVolume], old: &slint::ModelRc<SessionRow>) -> Vec<SessionRow> {
    let previous: Vec<_> = old.iter().collect();
    let mut rows: Vec<_> = live
        .iter()
        .map(|v| {
            let mut row = entry(v.directory_method().is_none(), Some(v));
            if !row.mounted {
                if let Some(draft) = previous
                    .iter()
                    .find(|r| !r.mounted && row.vault == r.vault && row.source == r.source)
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
                v.source() == std::path::Path::new(row.source.as_str())
                    && v.directory_method().is_none() == row.vault
            })
    }));
    if !rows.last().is_some_and(empty) {
        rows.push(entry(true, None));
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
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
        assert_eq!(core(&v), [Mount, Suspend, Close]);
        v.mountpoint = Some("/mount".into());
        assert_eq!(core(&v), [Suspend, Unmount, Close]);
        v.suspended = true;
        assert_eq!(core(&v), [Resume, Unmount, Close]);
        v.suspended = false;
        v.privilege_mode = PrivilegeMode::Unprivileged;
        assert_eq!(core(&v), [Unmount, Close]);
        v.method = "veracrypt".into();
        let keys = |v: &ActiveVolume, tab: i32, os| {
            options(tab, Some(v), os)
                .into_iter()
                .filter(|a| a.spec().group == "Keys")
                .collect::<Vec<_>>()
        };
        assert_eq!(keys(&v, 0, "linux"), [ChangeKey, TestKey]);
        v.method = "gocryptfs".into();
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
