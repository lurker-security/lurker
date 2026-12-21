use super::{helper, model, picker, response, show, MainWindow, SessionRow};
use lurker_core::{ActiveVolume, SessionCommand, SessionOperation};
use slint::{ComponentHandle, Model};
use std::{path::Path, thread};

fn display(v: &ActiveVolume) -> SessionRow {
    let point = v.mountpoint.as_deref().unwrap_or(Path::new("—")).display();
    let details = format!(
        "Source    {}\nMountpoint    {point}\nMapping    {}\nFilesystem    {}\nBackend    {}\nMode    {}",
        v.source().display(), v.mapper_path.display(), v.filesystem_type.as_deref().unwrap_or("—"),
        v.backend.as_deref().unwrap_or("—"), v.privilege_mode.as_str(),
    );
    SessionRow {
        state: v.state().into(),
        kind: v.category().into(),
        method: v.method.as_str().into(),
        source: v.source().to_string_lossy().as_ref().into(),
        point: point.to_string().into(),
        mounted: v.mountpoint.is_some(),
        vault: v.directory_method().is_none(),
        details: details.into(),
    }
}

fn operate(session: ActiveVolume, action: &str) -> Result<(), String> {
    let operation = match action {
        "mount" => match picker("folder")? {
            Some(path) => SessionOperation::Mount(path.into()),
            None => return Ok(()),
        },
        "unmount" => SessionOperation::Unmount,
        "close" => SessionOperation::Close,
        _ => return Err("Unknown session operation.".into()),
    };
    response(helper::change_session(&SessionCommand {
        session,
        operation,
    }))
    .map(|_| ())
    .map_err(|e| e.message)
}

pub(super) fn bind(window: &MainWindow) {
    select_rows(window, Vec::new());
}

fn select_rows(window: &MainWindow, rows: Vec<ActiveVolume>) {
    let weak = window.as_weak();
    window.on_session_action(move |action| {
        let Some(w) = weak.upgrade() else {
            return;
        };
        if w.get_busy() || w.get_action() != "session" {
            return;
        }
        let selected = rows.get(w.get_session_index() as usize).cloned();
        let operation = if action == "refresh" {
            None
        } else {
            let Some(row) = selected else {
                return;
            };
            Some((row, action.to_string()))
        };
        w.set_busy(true);
        let weak = w.as_weak();
        thread::spawn(move || {
            let error = operation.and_then(|(row, action)| operate(row, &action).err());
            let helper = helper::resolve_helper_path().ok();
            let result = helper::list_desktop_volumes(helper.as_deref());
            let _ = weak.upgrade_in_event_loop(move |w| {
                w.set_busy(false);
                if w.get_action() != "session" {
                    return;
                }
                let (live, error) = match result {
                    Ok(live) => (live, error),
                    Err(e) => (vec![], error.or(Some(e))),
                };
                w.set_session_index(0);
                w.set_session_rows(model(live.iter().map(display).collect()));
                select_rows(&w, live);
                if let Some(error) = error {
                    show(&w, Err(error));
                }
            });
        });
    });
}

// The public unmount action also locks storage. Only a matching session
// supports detaching its filesystem while preserving the unlocked vault.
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
            operate(row, "unmount")?;
            Ok("Filesystem unmounted. The vault remains open.".into())
        })();
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            show(&w, result);
        });
    });
}
