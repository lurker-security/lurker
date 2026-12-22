use crate::{show, MainWindow};
use lurker_core::{
    actions::Action,
    shredder::{Target, WARNING},
};
use slint::ComponentHandle;
use std::{cell::RefCell, path::PathBuf, thread};

pub fn active(w: &MainWindow) -> bool {
    matches!(w.get_action().as_str(), "scramble" | "shred")
}

pub fn clear(w: &MainWindow) {
    w.set_selected_file("".into());
    // Release the open file on reset, replacement or leaving the tab.
    w.on_shredder_submit(|_| {});
}

pub fn select(w: &MainWindow, paths: &[PathBuf]) {
    clear(w);
    let [path] = paths else {
        return show(w, Err("Select one regular file at a time.".into()));
    };
    let path = path.clone();
    w.set_busy(true);
    let weak = w.as_weak();
    thread::spawn(move || {
        let result = Target::open(&path);
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_busy(false);
            match result {
                Ok(target) => bind_target(&w, target),
                Err(e) => show(&w, Err(e.message)),
            }
        });
    });
}

fn bind_target(w: &MainWindow, target: Target) {
    // Debug formatting quotes the path and escapes control characters.
    w.set_selected_file(format!("{:?}\n{} bytes", target.path(), target.size()).into());
    let selection = RefCell::new(Some(target));
    let weak = w.as_weak();
    w.on_shredder_submit(move |confirmed| {
        let Some(w) = weak.upgrade() else { return };
        if w.get_busy() || !active(&w) || w.get_selected_file().is_empty() {
            return;
        }
        if !confirmed {
            if !w.get_message().is_empty() {
                return;
            }
            w.set_short_message(false);
            w.set_error(false);
            w.set_confirm(true);
            w.set_message(WARNING.into());
            w.set_countdown(10);
            return;
        }
        if !w.get_confirm() || w.get_countdown() <= 0 {
            return;
        }
        let Some(action @ (Action::Scramble | Action::Shred)) = Action::parse(&w.get_action())
        else {
            return;
        };
        let Some(target) = selection.take() else {
            return;
        };
        w.invoke_dismiss();
        w.set_selected_file("".into());
        w.set_busy(true);
        let weak = w.as_weak();
        thread::spawn(move || {
            let result = target.execute(action).map_err(|e| e.message);
            let _ = weak.upgrade_in_event_loop(move |w| {
                w.set_busy(false);
                show(&w, result);
            });
        });
    });
}
