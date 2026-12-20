use super::{helper, model, picker, response, show, MainWindow, SessionRow};
use lurker_core::{ActiveVolume, SessionCommand, SessionOperation};
use slint::ComponentHandle;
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
