//! Vault authority preview. Only public form attributes leave the UI thread.
use crate::{MainWindow, filesystems};
use lurker_core::{
    CreateCipher, CreateFilesystem as Fs, PrivilegeMode as Mode,
    actions::{Action, file_method_hint, volume_type},
    vault_modes::{self, Choice},
};
use slint::{ComponentHandle, Model};
use std::{path::Path, time::Duration};

fn scope(tab: i32, action: Action, source: &Path) -> bool {
    tab == 0
        && matches!(
            action,
            Action::Create | Action::Open
        )
        && !source.starts_with("/dev")
}

fn selectable(kind: lurker_core::VolumeType) -> bool {
    vault_modes::file_modes(std::env::consts::OS, kind).len() > 1
}

fn preview(
    action: vault_modes::Operation,
    method: &str,
    source: &Path,
    fs: Option<Fs>,
    credential: vault_modes::Credential,
    cipher: Option<CreateCipher>,
    tagged: bool,
) -> Option<[Choice; 2]> {
    if !source.as_os_str().is_empty() && source.metadata().is_ok_and(|m| !m.is_file()) {
        return None;
    }
    let kind = if method == "Automatic" {
        file_method_hint(source)?
    } else {
        volume_type(method)?
    };
    selectable(kind).then(|| {
        [Mode::Privileged, Mode::Unprivileged].map(|m| {
            vault_modes::selection(action, kind, m, fs, tagged).for_profile(credential, cipher)
        })
    })
}

fn clear(w: &MainWindow) {
    w.set_mode_visible(false);
    w.set_mode_blocked(false);
    w.set_requested_mode("".into());
    w.set_effective_mode("".into());
    w.set_mode_detail("".into());
    w.set_admin_reason("".into());
    w.set_user_reason("".into());
}

fn display(w: &MainWindow, [admin, user]: [Choice; 2], selected: Mode) {
    let (current, other) = if selected == Mode::Unprivileged {
        (&user, &admin)
    } else {
        (&admin, &user)
    };
    let disabled = |c: &Choice| if c.available { String::new() } else { c.reason.clone() };
    w.set_admin_reason(disabled(&admin).into());
    w.set_user_reason(disabled(&user).into());
    w.set_mode_visible(true);
    w.set_effective_mode(current.mode.as_str().into());
    w.set_mode_blocked(!current.available);
    w.set_mode_detail(disabled(if current.available { other } else { current }).into());
}

pub fn refresh(w: &MainWindow) {
    let revision = w.get_mode_revision().wrapping_add(1);
    w.set_mode_revision(revision);
    let Some(action) = Action::parse(&w.get_action()) else {
        return clear(w);
    };
    let field = |key: &str| {
        w.get_fields()
            .iter()
            .find(|f| f.key == key)
            .map(|f| f.value.to_string())
            .unwrap_or_default()
    };
    let source = field("@source");
    let method = w.get_method().to_string();
    let typed = volume_type(&method).is_some_and(selectable);
    // Automatic detection recognizes only LUKS headers.
    let automatic = method == "Automatic"
        && (selectable(lurker_core::VolumeType::Luks) || selectable(lurker_core::VolumeType::Luks1));
    if w.get_dialog_live() || w.get_device_target() || !scope(w.get_form_tab(), action, Path::new(&source)) || (!typed && !automatic) {
        return clear(w);
    }
    let action = if action == Action::Create {
        vault_modes::Operation::Create
    } else if w.get_fields().iter().any(|f| f.kind == "mount" && !f.checked) {
        vault_modes::Operation::Unlock
    } else {
        vault_modes::Operation::Mount
    };
    let fs = Fs::parse(&field("filesystem").to_ascii_lowercase());
    let tagged = !field("tag").is_empty();
    let requested = Mode::parse(&w.get_requested_mode());
    let credential = vault_modes::Credential::from_keyfile(w.get_auth() == "Keyfile");
    let cipher = (action == vault_modes::Operation::Create)
        .then(|| CreateCipher::parse(&field("cipher").to_ascii_lowercase()).unwrap_or_default());
    w.set_mode_visible(typed);
    w.set_mode_blocked(true);
    w.set_admin_reason("Checking availability…".into());
    w.set_user_reason("Checking availability…".into());
    w.set_mode_detail("Checking availability…".into());
    let weak = w.as_weak();
    slint::Timer::single_shot(Duration::from_millis(140), move || {
        if !weak
            .upgrade()
            .is_some_and(|w| w.get_mode_revision() == revision)
        {
            return;
        }
        std::thread::spawn(move || {
            let choices = preview(
                action,
                &method,
                Path::new(&source),
                fs,
                credential,
                cipher,
                tagged,
            )
            .map(|[admin, user]| {
                // Only the initial VeraCrypt default depends on installed helpers.
                let selected = requested.unwrap_or_else(|| {
                    let kind = volume_type(user.method).expect("known vault method");
                    vault_modes::preferred_file_mode(kind, || {
                        user.available && vault_modes::choice(action, kind, user.mode, fs).available
                    })
                });
                ([admin, user], selected)
            });
            let _ = weak.upgrade_in_event_loop(move |w| {
                if revision != w.get_mode_revision() {
                    return;
                }
                match choices {
                    Some((pair, selected)) => display(&w, pair, selected),
                    None => clear(&w),
                }
            });
        });
    });
}

pub fn choose(w: &MainWindow, name: &str) {
    if w.get_busy() || !w.get_mode_visible() {
        return;
    }
    match Mode::parse(name) {
        Some(Mode::Privileged) if w.get_admin_reason().is_empty() => (),
        Some(Mode::Unprivileged) if w.get_user_reason().is_empty() => (),
        _ => return,
    }
    w.set_requested_mode(name.into());
    w.set_effective_mode(name.into());
    filesystems::refresh(w, true);
    if w.get_mode_blocked() {
        refresh(w);
    }
}

pub fn apply(w: &MainWindow, args: &mut Vec<String>) -> Result<(), String> {
    if w.get_mode_blocked() {
        return Err(w.get_mode_detail().to_string());
    }
    if w.get_mode_visible() {
        // Pin even the default shown to the user. A dependency disappearing
        // after preview must never turn a login-user request into a root one.
        let mode = Mode::parse(&w.get_effective_mode()).ok_or("Check the vault mode.")?;
        args.insert(1, format!("--mode={}", mode.as_str()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(target_os = "linux")]
    fn tagged_vault_disables_login_mode_before_probing_the_worker() {
        let [_, user] = preview(
            vault_modes::Operation::Mount,
            "luks2",
            Path::new(""),
            None,
            vault_modes::Credential::from_keyfile(false),
            None,
            true,
        )
        .unwrap();
        assert!(!user.available);
        assert!(user.reason.contains("--tag"));
    }
    #[test]
    fn vault_scope_excludes_device_and_maintenance() {
        assert!(scope(0, Action::Create, Path::new("new-file")));
        assert!(!scope(0, Action::Open, Path::new("/dev/example")));
        assert!(!scope(1, Action::Open, Path::new("dir")));
        assert!(!scope(2, Action::Encrypt, Path::new("file")));
        assert!(!scope(0, Action::Check, Path::new("vault")));
        assert!(!scope(0, Action::Close, Path::new("vault")));
    }
}
