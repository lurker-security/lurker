//! One inventory for both tabs. The Slint model contains display values and
//! drafts. Only an observed ActiveVolume can authorize a session operation.
mod bulk;
mod details;
mod rows;

use super::{helper, logic, model, picker, response, show, MainWindow, SessionKind, SessionRow};
use lurker_core::{actions::Action, ActiveVolume, SessionCommand, SessionOperation};
use slint::{ComponentHandle, Model, VecModel};
use std::thread;

fn operate(session: ActiveVolume, operation: SessionOperation) -> Result<(), String> {
    response(helper::change_session(&SessionCommand {
        session,
        operation,
    }))
    .map(|_| ())
    .map_err(|e| e.message)
}

fn inventory() -> Result<Vec<ActiveVolume>, String> {
    let helper = helper::resolve_helper_path().ok();
    helper::list_desktop_volumes(helper.as_deref())
}

fn refresh(w: &MainWindow, operation: impl FnOnce() -> Result<(), String> + Send + 'static) {
    w.set_busy(true);
    let weak = w.as_weak();
    thread::spawn(move || {
        let error = operation().err();
        let current = inventory();
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            if w.get_action() != "session" {
                return;
            }
            let error = match current {
                Ok(live) => {
                    install(&w, live);
                    error
                }
                Err(e) => {
                    install(&w, vec![]);
                    Some(error.unwrap_or(e))
                }
            };
            if let Some(error) = error {
                show(&w, Err(error));
            }
        });
    });
}

fn ready(w: &MainWindow) -> bool {
    !w.get_busy()
        && w.get_bulk_mode() == 0
        && w.get_action() == "session"
        && w.get_message().is_empty()
        && w.get_device_names().row_count() == 0
}

fn add(w: &MainWindow, vault: bool) {
    let model = w.get_session_rows();
    if let Some(rows) = model.as_any().downcast_ref::<VecModel<SessionRow>>() {
        rows.push(rows::entry(
            if vault {
                SessionKind::VaultFile
            } else {
                SessionKind::Directory
            },
            None,
        ));
    }
}

fn edit(w: &MainWindow, index: usize, key: &str, value: &str) {
    if !ready(w) {
        return;
    }
    let model = w.get_session_rows();
    let Some(mut row) = model.row_data(index) else {
        return;
    };
    match key {
        "kind" if !row.live => {
            let kind = match value {
                "Device" => SessionKind::Device,
                "Vault File" => SessionKind::VaultFile,
                "Directory" => SessionKind::Directory,
                _ => return,
            };
            let mut replacement = rows::entry(kind, None);
            replacement.point = row.point;
            row = replacement;
        }
        "source" if !row.live => row.source = value.into(),
        "point" if !row.mounted && !row.suspended => row.point = value.into(),
        _ => return,
    }
    model.set_row_data(index, row);
}

fn remove_empty(w: &MainWindow, index: usize) {
    let model = w.get_session_rows();
    if !model.row_data(index).is_some_and(|row| rows::empty(&row)) {
        return;
    }
    if let Some(rows) = model.as_any().downcast_ref::<VecModel<SessionRow>>() {
        let selected = w.get_detail_index();
        if selected == index as i32 {
            details::close(w);
        } else if selected > index as i32 {
            w.set_detail_index(selected - 1);
        }
        rows.remove(index);
    }
}

fn browse(w: &MainWindow, index: usize, item: &str) {
    if item == "device" {
        w.set_device_row(index as i32);
        w.invoke_devices();
        return;
    }
    let destination = item == "point";
    let kind = if item == "file" { "file" } else { "folder" };
    w.set_busy(true);
    let weak = w.as_weak();
    thread::spawn(move || {
        let result = picker(kind);
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            match result {
                Ok(Some(path)) => edit(
                    &w,
                    index,
                    if destination { "point" } else { "source" },
                    &path,
                ),
                Ok(None) => (),
                Err(e) => show(&w, Err(e)),
            }
        });
    });
}

fn dialog(
    w: &MainWindow,
    index: i32,
    row: SessionRow,
    live: Option<&ActiveVolume>,
    action: Action,
) {
    if let Some(v) = live {
        if v.source().to_str().is_none() {
            return show(
                w,
                Err("This session path cannot be represented in a form.".into()),
            );
        }
    }
    w.set_dialog_row(index);
    logic::select(w, action.spec().name, live.map(|v| v.method.as_str()));
    let model = w.get_fields();
    for (i, mut field) in model.iter().enumerate() {
        match field.key.as_str() {
            "@source" => {
                if field.alternatives.row_count() > 0 {
                    crate::choices::activate(
                        &mut field,
                        i32::from(row.kind != SessionKind::Device),
                    );
                }
                field.value = row.source.clone();
                w.set_device_target(field.kind == "device");
            }
            "@dest" if !row.point.is_empty() => field.value = row.point.clone(),
            _ => continue,
        }
        model.set_row_data(i, field);
    }
    w.invoke_destination_edited();
    // An observed method and source are sufficient for read-only metadata
    // on most backends. Leave the form open if it still needs a credential.
    if live.is_some()
        && action == Action::MetadataDump
        && model.iter().all(|field| field.key == "@source")
    {
        w.invoke_submit(false);
    }
}

fn dismiss(w: &MainWindow) {
    w.set_dialog_row(-1);
    logic::select(w, "session", None);
}

pub fn finish(w: &MainWindow, result: Result<String, String>) {
    if w.get_dialog_live()
        && w.get_action() == "metadataDump"
        && w.get_dialog_row() == w.get_detail_index()
        && result.is_ok()
    {
        dismiss(w);
        return details::display(w, result);
    }
    if w.get_session_dialog() && result.is_ok() {
        let reload = w.get_dialog_live() && w.get_group() == "Keys" && w.get_details_open();
        w.set_result_heading(w.get_heading());
        dismiss(w);
        if reload {
            w.invoke_session_activate(w.get_detail_index(), "reload".into());
        }
        w.invoke_session_action("refresh".into());
    }
    show(w, result);
}

pub fn install(w: &MainWindow, live: Vec<ActiveVolume>) {
    let old = w.get_session_rows();
    let next = rows::merge(&live, &old);
    if w.get_details_open() {
        let index = w.get_detail_index() as usize;
        // Never let an inventory update redirect the selected row's controls.
        if !old
            .row_data(index)
            .zip(next.get(index))
            .is_some_and(|(a, b)| {
                a.live == b.live && a.kind == b.kind && a.source == b.source && a.method == b.method
            })
        {
            details::close(w);
        }
    }
    w.set_live_count(live.len() as i32);
    w.set_session_rows(model(next));
    let weak = w.as_weak();
    let targets = live.clone();
    w.on_close_all(move |force| {
        if let Some(w) = weak.upgrade() {
            if ready(&w) && !targets.is_empty() {
                let selected = targets.clone();
                refresh(&w, move || bulk::run(&selected, force));
            }
        }
    });
    let weak = w.as_weak();
    w.on_session_activate(move |i, item| {
        let Some(w) = weak.upgrade() else { return };
        let mounting = w.get_dialog_live()
            && w.get_dialog_row() == i
            && w.get_action() == "mount"
            && item == "Mount"
            && !w.get_busy();
        if !ready(&w) && !mounting {
            return;
        }
        let index = i as usize;
        let Some(row) = w.get_session_rows().row_data(index) else {
            return;
        };
        let snapshot = live.get(index);
        match item.as_str() {
            "remove" => return remove_empty(&w, index),
            "details" if w.get_detail_index() == i => return details::close(&w),
            "details" | "reload" => return details::open(&w, i, &row, snapshot),
            "Information"
                if snapshot.is_some_and(|v| v.backend.as_deref() != Some("hdiutil")) && w.get_detail_index() == i =>
            {
                return details::open(&w, i, &row, snapshot);
            }
            "point" if !row.mounted && !row.suspended => return browse(&w, index, &item),
            "source" if !row.live => {
                let picker = match row.kind {
                    SessionKind::Device => "device",
                    SessionKind::VaultFile => "file",
                    SessionKind::Directory => "folder",
                };
                return browse(&w, index, picker);
            }
            _ => (),
        }
        let Some(action) = rows::action(&row, snapshot, &item) else {
            return;
        };
        if let Some(session) = snapshot {
            let operation = match action {
                Action::Mount if mounting => {
                    let point = w
                        .get_fields()
                        .iter()
                        .find(|f| f.key == "@dest")
                        .unwrap()
                        .value;
                    if !std::path::Path::new(point.as_str()).is_absolute() {
                        return show(&w, Err("Choose an absolute mount point.".into()));
                    }
                    dismiss(&w);
                    SessionOperation::Mount(point.as_str().into())
                }
                Action::Mount if !row.point.is_empty() => {
                    SessionOperation::Mount(row.point.as_str().into())
                }
                Action::Close => SessionOperation::Close,
                Action::Unmount => SessionOperation::Unmount,
                _ => return dialog(&w, i, row, snapshot, action),
            };
            let session = session.clone();
            refresh(&w, move || operate(session, operation));
        } else {
            dialog(&w, i, row, None, action);
        }
    });
}

pub(super) fn bind(window: &MainWindow) {
    install(window, vec![]);
    add(window, true);
    let weak = window.as_weak();
    window.on_hide_details(move || {
        if let Some(w) = weak.upgrade() {
            details::close(&w);
        }
    });
    let weak = window.as_weak();
    window.on_session_action(move |action| {
        if let Some(w) = weak.upgrade() {
            if ready(&w) && action == "refresh" {
                refresh(&w, || Ok(()));
            }
        }
    });
    let weak = window.as_weak();
    window.on_session_add(move || {
        if let Some(w) = weak.upgrade() {
            if ready(&w) {
                add(&w, w.get_tab() == 0);
            }
        }
    });
    let weak = window.as_weak();
    window.on_session_edit(move |i, key, value| {
        if let Some(w) = weak.upgrade() {
            edit(&w, i as usize, &key, &value);
        }
    });
    let weak = window.as_weak();
    window.on_cancel_dialog(move || {
        if let Some(w) = weak.upgrade() {
            if w.get_session_dialog() && !w.get_busy() {
                dismiss(&w);
            }
        }
    });
}

// The Close form offers filesystem-only unmount through the shared action.
pub(super) fn unmount_only(w: &MainWindow) {
    if w.get_busy() || w.get_action() != "close" {
        return;
    }
    let fields = w.get_fields().iter().collect();
    let Ok((args, _)) = crate::logic::prepare("unmount", &w.get_method(), fields, false) else {
        return show(
            w,
            Err("Choose a mounted vault and clear the close override.".into()),
        );
    };
    w.set_busy(true);
    let weak = w.as_weak();
    thread::spawn(move || {
        let result = (|| {
            let req = lurker_core::actions::Request::parse(
                &args.into_iter().map(Into::into).collect::<Vec<_>>(),
            )
            .map_err(|e| e.message)?;
            let helper = helper::resolve_helper_path()?;
            let live = helper::list_desktop_volumes(Some(&helper))?;
            let mut matches = live.into_iter().filter(|row| {
                row.directory_method().is_none()
                    && row.mountpoint.is_some()
                    && lurker_core::actions::matches_session(row, &req.paths[0])
                    && req.method().is_none_or(|m| m == row.method)
                    && req
                        .text("tag")
                        .is_none_or(|tag| row.mapper_name.strip_prefix("lurker_") == Some(tag))
            });
            let row = matches
                .next()
                .ok_or("Choose a mounted vault listed in Sessions.")?;
            if matches.next().is_some() {
                return Err("Select one vault by its mount point.".into());
            }
            let apfs = row.backend.as_deref() == Some("diskutil");
            operate(row, SessionOperation::Unmount)?;
            Ok(if apfs {
                "APFS volume unmounted and locked."
            } else {
                "Filesystem unmounted. The vault remains open."
            }.into())
        })();
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            show(&w, result);
        });
    });
}
