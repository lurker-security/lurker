#[cfg(test)]
#[path = "../../test_scratch.rs"]
mod test_scratch;

#[cfg(test)]
fn test_directory() -> std::path::PathBuf {
    test_scratch::directory(lurker_core::effective_uid()).unwrap()
}

mod appearance;
mod choices;
mod devices;
mod filesystems;
mod helper;
mod logic;
mod modes;
mod navigation;
mod sessions;
mod shredder;
mod veracrypt;

use helper::{resolve_helper_path, run_helper};
use logic::{model, select};
use lurker_core::{
    actions::{Maintenance, Request, Route, Secrets},
    AppError, AppResult, CommandAction, OperationResponse,
};
use navigation::switch;
use slint::{
    winit_030::{winit::event::WindowEvent, EventResult, WinitWindowAccessor},
    BackendSelector, ComponentHandle, Model, Timer, TimerMode,
};
use std::{
    cell::RefCell, ffi::OsString, path::PathBuf, process::Command, rc::Rc, thread, time::Duration,
};

slint::include_modules!();

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if let Some(result) = veracrypt::worker() {
        return result.map_err(Into::into);
    }
    let backend = BackendSelector::new()
        .backend_name("winit".into())
        .renderer_name("software".into());
    #[cfg(not(target_os = "macos"))]
    let backend = backend.with_winit_window_attributes_hook(|attributes| {
        let rgba = include_bytes!(concat!(env!("OUT_DIR"), "/window-icon.rgba"));
        let icon = slint::winit_030::winit::window::Icon::from_rgba(rgba.to_vec(), 128, 128)
            .expect("invalid embedded window icon");
        attributes.with_window_icon(Some(icon))
    });
    backend.select()?;
    #[cfg(not(target_os = "macos"))]
    slint::set_xdg_app_id("io.lurker.desktop")?;
    let window = MainWindow::new()?;
    appearance::install(&window);
    bind(&window);
    switch(&window, 0);
    install_window_events(&window);
    window.run()?;
    Ok(())
}

fn show(window: &MainWindow, result: Result<String, String>) {
    window.set_error(result.is_err());
    window.set_short_message(
        result
            .as_ref()
            .is_ok_and(|s| s.len() < 120 && !s.contains('\n')),
    );
    window.set_confirm(false);
    window.set_message(result.unwrap_or_else(|e| e).into());
}
fn response(r: Result<OperationResponse, String>) -> AppResult<String> {
    let r = r.map_err(AppError::new)?;
    let logs = r
        .logs
        .iter()
        .map(|l| l.message.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    if let Some(update) = r.session_update {
        update.apply();
    }
    if !r.ok {
        return Err(AppError::new(r.error.unwrap_or(logs)));
    }
    Ok(if logs.is_empty() {
        "Operation complete.".into()
    } else {
        logs
    })
}
fn storage(cmd: CommandAction) -> AppResult<String> {
    let helper = resolve_helper_path().map_err(AppError::new)?;
    response(run_helper(&helper, cmd))
}
fn execute(args: Vec<String>, secrets: Secrets) -> AppResult<String> {
    let req = Request::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())?;
    match req.route(&secrets)? {
        Route::Storage(cmd) => storage(cmd),
        Route::Native(kind) if req.native_authorization(kind) => {
            let helper = resolve_helper_path().map_err(AppError::new)?;
            response(helper::maintenance(
                &helper,
                Maintenance {
                    maintenance: args,
                    secrets,
                },
            ))
        }
        Route::Native(kind) => req.run_native(kind, &secrets),
        Route::File(backend) => req.run_file(backend, &secrets),
        Route::Shredder => Err(AppError::new(
            "Shredder requires a confirmed file selection.",
        )),
        Route::Sessions | Route::Shutdown(_) => Err(AppError::new("Select a row in Sessions.")),
        Route::Generate => req.generate(),
        Route::Benchmark => req.benchmark(|cmd| {
            let helper = resolve_helper_path().map_err(AppError::new)?;
            let mut result = run_helper(&helper, cmd).map_err(AppError::new)?;
            result.session_update = None;
            response(Ok(result)).map(|_| ())
        }),
    }
}

fn submit(window: &MainWindow, confirmed: bool) -> Result<(), String> {
    if window.get_dialog_live() && window.get_action() == "open" {
        window.invoke_session_activate(window.get_dialog_row(), "Open".into());
        return Ok(());
    }
    if window.get_busy() {
        return Ok(());
    }
    let fields = window.get_fields().iter().collect();
    let (mut args, secrets) = logic::prepare(
        &window.get_action(),
        &window.get_method(),
        fields,
        confirmed,
    )?;
    if window.get_dialog_live()
        && window.get_action() == "metadataDump"
        && window.get_dialog_row() == window.get_detail_index()
    {
        args.insert(1, "--json".into());
    }
    modes::apply(window, &mut args)?;
    let req = Request::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
        .map_err(|e| e.message)?;
    if req.needs_confirmation() && !confirmed {
        window.set_error(false);
        window.set_confirm(true);
        let warning = if window.get_action() == "create" && window.get_method() == "apple" && window.get_device_target() {
            "Creating encrypted APFS erases all data on the selected target. Check your backup before continuing."
        } else {
            "Check the target and your backup before continuing. This action can interrupt access or replace existing data."
        };
        let targets = req.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join("\n");
        window.set_message(format!("{} on\n{targets}\n\n{warning}", window.get_heading()).into());
        return Ok(());
    }
    window.set_busy(true);
    let fields = window.get_fields();
    for (i, mut f) in fields.iter().enumerate() {
        if choices::clear_credentials(&mut f)
            || f.kind == "flag" && window.get_action() != "generatePassphrase"
        {
            f.value = "".into();
            fields.set_row_data(i, f)
        }
    }
    window.set_upgrade(false);
    if veracrypt::interactive(&req) {
        veracrypt::start(window, args, secrets);
        return Ok(());
    }
    let weak = window.as_weak();
    thread::spawn(move || {
        let result = execute(args, secrets).map_err(|e| e.message);
        let _ = weak.upgrade_in_event_loop(move |window| {
            window.set_busy(false);
            if window.get_action() == "generatePassphrase" {
                match result {
                    Ok(value) => window.set_generated(value.into()),
                    Err(error) => show(&window, Err(error)),
                }
            } else {
                sessions::finish(&window, result);
            }
        });
    });
    Ok(())
}
fn update(window: &MainWindow, index: usize, path: &str) {
    let fields = window.get_fields();
    if let Some(mut field) = fields.row_data(index) {
        field.value = path.into();
        fields.set_row_data(index, field);
        if index == 0 {
            modes::refresh(window);
        }
        if index == 0 && window.get_action() == "create" {
            filesystems::refresh(window, false);
        }
    }
}
fn dropped(window: &MainWindow, paths: &[PathBuf]) {
    if !window.get_can_drop() || window.get_busy() || !window.get_message().is_empty() {
        return;
    }
    if shredder::active(window) {
        return shredder::select(window, paths);
    }
    match logic::drop_path(paths) {
        Ok(value) => update(window, 0, value),
        Err(error) => show(window, Err(error)),
    }
}
fn install_window_events(window: &MainWindow) {
    let weak = window.as_weak();
    let pending = Rc::new(RefCell::new(Vec::<PathBuf>::new()));
    let timer = Timer::default();
    window.window().on_winit_window_event(move |_, event| {
        let Some(w) = weak.upgrade() else {
            return EventResult::Propagate;
        };
        // A Tab press can move focus outside the footer during the countdown.
        // Escape must still cancel either request from anywhere in the window.
        if w.get_bulk_mode() != 0 {
            use slint::winit_030::winit::keyboard::{Key, NamedKey};
            if let WindowEvent::KeyboardInput { event, .. } = event {
                if event.state.is_pressed() && event.logical_key == Key::Named(NamedKey::Escape) {
                    w.set_bulk_mode(0);
                    return EventResult::PreventDefault;
                }
            }
        }
        if w.get_busy() || !w.get_message().is_empty() {
            return EventResult::Propagate;
        }
        if matches!(event, WindowEvent::Focused(true)) {
            if w.get_action() == "session" {
                w.invoke_session_action("refresh".into());
            }
            modes::refresh(&w);
            filesystems::refresh(&w, true);
        }
        if !w.get_can_drop() {
            return EventResult::Propagate;
        }
        match event {
            WindowEvent::HoveredFile(_) => w.set_dragging(true),
            WindowEvent::HoveredFileCancelled => w.set_dragging(false),
            WindowEvent::DroppedFile(path) => {
                w.set_dragging(false);
                pending.borrow_mut().push(path.clone());
                let pending = pending.clone();
                let target = w.as_weak();
                let action = w.get_action();
                timer.start(
                    TimerMode::SingleShot,
                    Duration::from_millis(90),
                    move || {
                        let paths = std::mem::take(&mut *pending.borrow_mut());
                        if let Some(w) = target.upgrade() {
                            if w.get_action() == action {
                                dropped(&w, &paths)
                            }
                        }
                    },
                );
            }
            _ => return EventResult::Propagate,
        }
        EventResult::PreventDefault
    })
}

fn picker(kind: &str) -> Result<Option<String>, String> {
    let result = if cfg!(target_os = "macos") {
        let dialog = match kind {
            "folder" => "POSIX path of (choose folder)",
            "save" => "POSIX path of (choose file name)",
            _ => "POSIX path of (choose file)",
        };
        Command::new("/usr/bin/osascript")
            .args(["-e", dialog])
            .output()
    } else {
        let mut cmd = Command::new("zenity");
        cmd.arg("--file-selection");
        if kind == "folder" {
            cmd.arg("--directory");
        }
        if kind == "save" {
            cmd.arg("--save");
        }
        match cmd.output() {
            Ok(result) => Ok(result),
            Err(_) => Command::new("kdialog")
                .arg(match kind {
                    "folder" => "--getexistingdirectory",
                    "save" => "--getsavefilename",
                    _ => "--getopenfilename",
                })
                .output(),
        }
    }
    .map_err(|_| "File picker unavailable. Enter a path directly.".to_owned())?;
    if !result.status.success() {
        return Ok(None);
    }
    let path =
        String::from_utf8(result.stdout).map_err(|_| "The selected path cannot be displayed.")?;
    Ok(Some(path.strip_suffix('\n').unwrap_or(&path).to_owned()))
}
fn bind(window: &MainWindow) {
    window.global::<Paths>().on_filename(|path, stem| {
        let path = std::path::Path::new(path.as_str());
        let name = if stem {
            path.file_stem()
        } else {
            path.file_name()
        };
        name.and_then(|value| value.to_str())
            .unwrap_or_default()
            .into()
    });
    sessions::bind(window);
    choices::bind(window);
    let w = window.as_weak();
    window.window().on_close_requested(move || {
        if let Some(w) = w.upgrade() {
            if w.get_console_active() {
                w.invoke_console_reply("cancel".into(), "".into());
            }
            w.invoke_dismiss();
        }
        slint::CloseRequestResponse::HideWindow
    });
    let w = window.as_weak();
    window.on_choose_mode(move |mode| {
        if let Some(w) = w.upgrade() {
            modes::choose(&w, &mode);
        }
    });
    let w = window.as_weak();
    window.on_destination_edited(move || {
        if let Some(w) = w.upgrade() {
            filesystems::refresh(&w, false);
            modes::refresh(&w);
        }
    });
    window.on_valid_number(|value, min, max| logic::valid_number(&value, min, max));
    window.on_step_value(|value, min, max, delta| {
        logic::stepped(&value, min, max, delta)
            .unwrap_or_default()
            .into()
    });
    let w = window.as_weak();
    window.on_change_tab(move |i| {
        if let Some(w) = w.upgrade() {
            if w.get_session_dialog() || w.get_busy() || w.get_bulk_mode() != 0 {
                return;
            }
            switch(&w, i)
        }
    });
    let w = window.as_weak();
    window.on_choose_action(move |name| {
        if let Some(w) = w.upgrade() {
            if w.get_session_dialog() || w.get_busy() || w.get_bulk_mode() != 0 {
                return;
            }
            if name != "session" && w.get_details_open() {
                w.invoke_hide_details();
            }
            w.set_scope(0);
            select(&w, &name, None);
            if name == "session" {
                w.invoke_session_action("refresh".into());
            }
        }
    });
    let w = window.as_weak();
    window.on_choose_variant(move |index| {
        if let Some(w) = w.upgrade() {
            if let Some(name) = w.get_variants().row_data(index as usize) {
                select(&w, &name, Some(&w.get_method()));
            }
        }
    });
    let w = window.as_weak();
    window.on_choose_scope(move |index| {
        if let Some(w) = w.upgrade() {
            w.set_scope(index);
            select(&w, &w.get_action(), None);
        }
    });
    let w = window.as_weak();
    window.on_choose_method(move |method| {
        if let Some(w) = w.upgrade() {
            select(&w, &w.get_action(), Some(&method))
        }
    });
    let w = window.as_weak();
    window.on_submit(move |confirmed| {
        if let Some(w) = w.upgrade() {
            if shredder::active(&w) {
                return w.invoke_shredder_submit(confirmed);
            }
            if let Err(e) = submit(&w, confirmed) {
                show(&w, Err(e))
            }
        }
    });
    let w = window.as_weak();
    window.on_reset(move || {
        if let Some(w) = w.upgrade() {
            shredder::clear(&w);
            select(&w, &w.get_action(), None)
        }
    });
    let w = window.as_weak();
    window.on_browse(move |index| {
        let Some(w) = w.upgrade() else { return };
        if w.get_busy() {
            return;
        }
        let index = index.max(0) as usize;
        let kind = if shredder::active(&w) {
            "file".to_owned()
        } else if let Some(field) = w.get_fields().row_data(index) {
            if field.kind == "mount" {
                "folder".to_owned()
            } else {
                field.kind.to_string()
            }
        } else {
            return;
        };
        if kind == "device" {
            return w.invoke_devices();
        }
        w.set_busy(true);
        let weak = w.as_weak();
        thread::spawn(move || {
            let result = picker(&kind);
            let _ = weak.upgrade_in_event_loop(move |w| {
                w.set_busy(false);
                match result {
                    Ok(Some(path)) if w.get_can_drop() && index == 0 => {
                        dropped(&w, &[PathBuf::from(path)])
                    }
                    Ok(Some(path)) => update(&w, index, &path),
                    Ok(None) => (),
                    Err(e) => show(&w, Err(e)),
                }
            });
        });
    });
    // Device enumeration is strictly on demand.
    let w = window.as_weak();
    window.on_devices(move || {
        let Some(w) = w.upgrade() else { return };
        if w.get_busy() {
            return;
        }
        w.set_busy(true);
        let weak = w.as_weak();
        thread::spawn(move || {
            let devices = devices::list_block_devices();
            let _ = weak.upgrade_in_event_loop(move |w| {
                w.set_busy(false);
                if devices.is_empty() {
                    show(&w, Err("No devices found.".into()));
                    return;
                }
                w.set_device_names(model(
                    devices
                        .iter()
                        .map(|d| {
                            format!("{}    {}    {}    {}", d.path, d.label, d.kind, d.sub).into()
                        })
                        .collect(),
                ));
            });
        });
    });
    let w = window.as_weak();
    window.on_choose_device(move |index| {
        if let Some(w) = w.upgrade() {
            if let Some(label) = w.get_device_names().row_data(index as usize) {
                if let Some(path) = label.split_whitespace().next() {
                    let row = w.get_device_row();
                    w.set_device_row(-1);
                    w.set_device_names(Default::default());
                    if row >= 0 {
                        w.invoke_session_edit(row, "source".into(), path.into());
                    } else {
                        update(&w, 0, path)
                    }
                }
            }
            w.set_device_names(Default::default());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use slint::platform::software_renderer::{
        MinimalSoftwareWindow, RepaintBufferType, Rgb565Pixel,
    };
    use slint::platform::{EventLoopProxy, Platform, PlatformError, WindowAdapter};

    use slint::PhysicalSize;

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    thread_local! {
        static TEST_CLOCK: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
        static TEST_WINDOW: Rc<MinimalSoftwareWindow> =
            MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    }

    static TEST_LOCK: Mutex<()> = Mutex::new(());

    type TestEvent = Box<dyn FnOnce() + Send>;
    static TEST_EVENTS: Mutex<Vec<TestEvent>> = Mutex::new(Vec::new());
    static ACCEPT_EVENTS: AtomicBool = AtomicBool::new(false);
    static EVENT_QUEUED: std::sync::Condvar = std::sync::Condvar::new();
    struct TestProxy;
    impl EventLoopProxy for TestProxy {
        fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
            Ok(())
        }
        fn invoke_from_event_loop(&self, event: TestEvent) -> Result<(), slint::EventLoopError> {
            let mut events = TEST_EVENTS.lock().unwrap();
            if !ACCEPT_EVENTS.load(Ordering::Relaxed) {
                return Err(slint::EventLoopError::NoEventLoopProvider);
            }
            events.push(event);
            EVENT_QUEUED.notify_one();
            Ok(())
        }
    }

    struct TestPlatform {
        with_proxy: bool,
    }

    impl Platform for TestPlatform {
        fn duration_since_start(&self) -> Duration {
            TEST_CLOCK.get()
        }

        fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
            // Slint installs one process-wide proxy across the per-thread test platforms.
            static INSTALLED: AtomicBool = AtomicBool::new(false);
            (self.with_proxy && !INSTALLED.swap(true, Ordering::Relaxed))
                .then(|| Box::new(TestProxy) as Box<dyn EventLoopProxy>)
        }
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
            Ok(TEST_WINDOW.with(|window| window.clone()))
        }
    }

    // A component test never asks for access to the user's tracked sessions.
    fn bind(window: &MainWindow) {
        super::bind(window);
        window.on_session_action(|action| assert_eq!(action, "refresh"));
    }

    fn setup_test_window() -> Rc<MinimalSoftwareWindow> {
        setup_test_window_with_proxy(false)
    }

    fn setup_test_window_with_proxy(with_proxy: bool) -> Rc<MinimalSoftwareWindow> {
        // Only asynchronous tests drain live probes. Other tests supply their own availability.
        {
            let mut events = TEST_EVENTS.lock().unwrap();
            ACCEPT_EVENTS.store(with_proxy, Ordering::Relaxed);
            events.clear();
        }
        slint::platform::set_platform(Box::new(TestPlatform { with_proxy })).unwrap();
        let window = TEST_WINDOW.with(|test_window| test_window.clone());
        window.set_size(PhysicalSize::new(1280, 900));
        window
    }

    fn render(window: &Rc<MinimalSoftwareWindow>) -> Vec<Rgb565Pixel> {
        let events = std::mem::take(&mut *TEST_EVENTS.lock().unwrap());
        for event in events {
            event();
        }
        slint::platform::update_timers_and_animations();
        slint::private_unstable_api::re_exports::ChangeTracker::run_change_handlers();
        window.request_redraw();
        let mut buffer = vec![Rgb565Pixel::default(); 1280 * 900];
        window.draw_if_needed(|renderer| {
            renderer.render(&mut buffer, 1280);
        });
        slint::platform::update_timers_and_animations();
        slint::private_unstable_api::re_exports::ChangeTracker::run_change_handlers();
        buffer
    }

    fn snapshot(window: &Rc<MinimalSoftwareWindow>, name: &str) {
        let Some(directory) = std::env::var_os("LURKER_UI_SNAPSHOT_DIR") else {
            return;
        };
        let directory = std::path::PathBuf::from(directory);
        std::fs::create_dir_all(&directory).unwrap();
        window.request_redraw();
        window.draw_if_needed(|renderer| {
            let mut pixels = vec![Rgb565Pixel::default(); 1280 * 900];
            renderer.render(&mut pixels, 1280);
            let mut ppm = b"P6\n1280 900\n255\n".to_vec();
            for pixel in pixels {
                let rgb: slint::Rgb8Pixel = pixel.into();
                ppm.extend_from_slice(&[rgb.r, rgb.g, rgb.b]);
            }
            std::fs::write(directory.join(format!("{name}.ppm")), ppm).unwrap();
        });
    }

    #[test]
    fn drop_accepts_one_regular_file_only() {
        let file = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        assert!(logic::drop_path(std::slice::from_ref(&file)).is_ok());
        assert!(logic::drop_path(&[file.clone(), file.clone()]).is_err());
        assert!(logic::drop_path(&[file.parent().unwrap().into()]).is_err());
    }

    fn click(w: &MainWindow, x: f32, y: f32) {
        use slint::platform::{PointerEventButton, WindowEvent};
        let position = slint::LogicalPosition::new(x, y);
        let button = PointerEventButton::Left;
        w.window()
            .dispatch_event(WindowEvent::PointerMoved { position });
        w.window()
            .dispatch_event(WindowEvent::PointerPressed { position, button });
        w.window()
            .dispatch_event(WindowEvent::PointerReleased { position, button });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unavailable_modes_cannot_be_activated_or_silently_replaced() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        w.invoke_choose_action("create".into());
        w.invoke_choose_method("luks2".into());
        // Deterministic pending and disabled states, without spawning a backend.
        assert!(w.get_mode_visible());
        assert!(w.get_mode_blocked());
        w.set_user_reason("Unavailable".into());
        w.set_admin_reason("".into());
        render(&surface);
        click(&w, 650., 270.);
        assert!(w.get_requested_mode().is_empty());
        click(&w, 556., 270.);
        assert_eq!(w.get_requested_mode(), "privileged");
        let mut args = vec!["create".to_owned(), "--".to_owned()];
        assert!(modes::apply(&w, &mut args).is_err());
        w.set_mode_blocked(false);
        modes::apply(&w, &mut args).unwrap();
        assert_eq!(args[1], "--mode=privileged");
        let row = w.get_fields().iter().position(|f| f.key == "$new").unwrap();
        w.invoke_choose_type(row as i32, "Passphrase".into());
        assert_eq!(w.get_requested_mode(), "privileged");
        w.invoke_change_tab(2);
        assert!(!w.get_mode_visible());
        assert!(w.get_requested_mode().is_empty());
        w.hide().unwrap();
    }

    #[test]
    fn method_buttons_and_unified_pages_follow_the_catalog() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        for action in ["open", "close", "metadataDump"] {
            w.invoke_change_tab(0);
            w.invoke_choose_action(action.into());
            let methods = w.get_methods().iter().map(|m| m.to_string()).collect::<Vec<_>>();
            assert_eq!(methods.first().map(String::as_str), Some("Automatic"), "{action}");
            if methods.iter().any(|m| m == "veracrypt") {
                assert_eq!(methods.get(1).map(String::as_str), Some("veracrypt"), "{action}");
            }
        }
        for tab in [0, 1] {
            w.invoke_change_tab(tab);
            assert_eq!(w.get_action(), "session");
            for item in w
                .get_actions()
                .iter()
                .filter(|i| i.title == "Keys" || i.title == "Metadata")
            {
                w.invoke_choose_action(item.name.clone());
                assert_eq!(w.get_heading(), item.title);
                update(&w, 0, "target");
                for (i, variant) in w.get_variants().iter().enumerate() {
                    w.invoke_choose_variant(i as i32);
                    assert_eq!(w.get_action(), variant);
                    assert_eq!(w.get_fields().row_data(0).unwrap().value, "target");
                    assert_eq!(
                        w.get_button_label(),
                        w.get_variant_labels().row_data(i).unwrap()
                    );
                }
            }
        }
        w.invoke_change_tab(2);
        render(&surface);
        assert_eq!(w.get_method(), "age");
        w.set_method_reasons(logic::strings(["", "GnuPG is unavailable.", ""]));
        render(&surface);
        snapshot(&surface, "file-methods");
        click(&w, 671., 302.);
        render(&surface);
        assert_eq!(w.get_method(), "age");
        assert_eq!(w.get_method_notice(), "GnuPG is unavailable.");
        click(&w, 350., 110.);
        render(&surface);
        assert!(w.get_method_notice().is_empty());
        w.set_method_reasons(Default::default());
        render(&surface);
        click(&w, 671., 302.);
        render(&surface);
        assert_eq!(w.get_method(), "gnupg");
        assert!(w.get_actions().iter().all(|item| item.name != "session"));
        w.hide().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_luks1_button_reveals_before_selecting() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        w.invoke_choose_action("create".into());
        w.set_method_reasons(Default::default());
        assert_eq!(w.get_methods().iter().map(|m| m.to_string()).collect::<Vec<_>>(),
            ["veracrypt", "luks2", "luks1"]);
        assert_eq!(w.get_method(), "luks2");
        assert_eq!(w.get_method_overflow(), 2);
        assert!(!w.get_methods_expanded());
        render(&surface);
        snapshot(&surface, "vault-methods-collapsed");
        click(&w, 720., 213.);
        render(&surface);
        assert!(w.get_methods_expanded());
        assert_eq!(w.get_method(), "luks2");
        snapshot(&surface, "vault-methods-expanded");
        click(&w, 720., 213.);
        render(&surface);
        assert_eq!(w.get_method(), "luks1");
        w.invoke_choose_action("open".into());
        render(&surface);
        assert!(!w.get_methods_expanded());
        assert_eq!(w.get_methods().row_data(0).unwrap(), "Automatic");
        assert_eq!(w.get_methods().row_data(1).unwrap(), "veracrypt");
        assert_eq!(w.get_method(), "Automatic");
        w.invoke_choose_method("luks1".into());
        assert_eq!(w.get_method(), "luks1");
        w.invoke_change_tab(2);
        assert_eq!(w.get_method_overflow(), -1);
        w.hide().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn filesystem_popup_ignores_disabled_rows_and_applies_enabled_choices() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        w.invoke_choose_action("create".into());
        // Deterministic installation fixture, independent of the host's tools.
        let fields = w.get_fields();
        let (index, mut fs) = fields
            .iter()
            .enumerate()
            .find(|(_, f)| f.key == "filesystem")
            .unwrap();
        assert_eq!(fs.value, "Btrfs");
        fs.reasons = logic::strings(["", "", "", "Missing mkntfs", "", "", "Missing zpool"]);
        fields.set_row_data(index, fs);
        render(&surface);
        snapshot(&surface, "create");
        w.set_zoom(0.8);
        render(&surface);
        snapshot(&surface, "create-wide");
        w.set_zoom(1.);
        render(&surface);
        let size = || fields.iter().find(|f| f.kind == "size").unwrap();
        click(&w, 610., 465.);
        key(&w, "1.5");
        render(&surface);
        click(&w, 720., 465.);
        render(&surface);
        assert_eq!(size().value, "2.5");
        click(&w, 509., 465.);
        render(&surface);
        assert_eq!(size().value, "1.5");
        click(&w, 808., 465.);
        render(&surface);
        snapshot(&surface, "size-units");
        click(&w, 808., 580.);
        render(&surface);
        assert_eq!(size().value, "1.5");
        assert_eq!(size().unit, "TiB");
        click(&w, 610., 639.);
        render(&surface);
        click(&w, 610., 483.);
        render(&surface);
        assert_eq!(fields.row_data(index).unwrap().value, "Btrfs");
        click(&w, 610., 407.);
        render(&surface);
        assert_eq!(fields.row_data(index).unwrap().value, "ext4");

        w.hide().unwrap();
    }

    #[test]
    fn key_slot_stepper_filters_input_and_stops_at_method_limits() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.set_action("testKey".into());
        for (method, limit) in [("geli", 1), ("luks1", 7), ("luks2", 31)] {
            let slot = logic::form(lurker_core::actions::Action::TestKey, 0, method)
                .into_iter()
                .find(|f| f.key == "key-slot")
                .unwrap();
            assert_eq!(slot.maximum, limit);
            assert_eq!(logic::stepped("", 0, limit, 1).as_deref(), Some("0"));
            assert_eq!(logic::stepped("0", 0, limit, -1), None);
            assert_eq!(logic::stepped(&limit.to_string(), 0, limit, 1), None);
            assert!(!logic::valid_number("1.2", 0, limit));
            assert!(!logic::valid_number("a", 0, limit));
            w.set_fields(model(vec![slot]));
            render(&surface);
        }
        click(&w, 605., 220.);
        key(&w, "3");
        render(&surface);
        key(&w, "x");
        key(&w, ".");
        render(&surface);
        let value = || w.get_fields().row_data(0).unwrap().value;
        assert_eq!(value(), "3");
        click(&w, 650., 220.);
        render(&surface);
        assert_eq!(value(), "4");
        click(&w, 510., 220.);
        render(&surface);
        assert_eq!(value(), "3");
        snapshot(&surface, "key-slot");
        w.hide().unwrap();
    }

    #[test]
    fn zoom_reaches_250_percent_and_resets_in_the_same_window() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        for step in 10..=25 {
            render(&surface);
            let z = w.get_zoom();
            assert!((z * 10. - step as f32).abs() < 0.01, "step {step}, got {z}");
            // The plus button spans 24–52 units from the right edge, or 10–38 when narrow.
            click(&w, 1280. - 31. * z, 36. * z);
        }
        render(&surface);
        assert_eq!(w.get_zoom(), 2.5);
        snapshot(&surface, "zoom");
        click(&w, 1280. - 64. * 2.5, 90.);
        render(&surface);
        assert_eq!(w.get_zoom(), 1.);
        w.hide().unwrap();
    }

    #[test]
    fn theme_button_changes_only_the_workspace_on_all_tabs() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        let toggle = || click(&w, 190., 36.);
        for tab in 0..4 {
            w.invoke_change_tab(tab);
            let action = w.get_action();
            let method = w.get_method();
            update(&w, 0, "draft".into());
            let dark = render(&surface);
            assert_eq!(w.get_appearance(), Appearance::Dark);
            toggle();
            let light = render(&surface);
            assert_eq!(w.get_appearance(), Appearance::Light);
            let red = |pixels: &[Rgb565Pixel], x: usize| {
                let rgb: slint::Rgb8Pixel = pixels[120 * 1280 + x].into();
                rgb.r
            };
            // Sample the rail and the empty workspace gutter, away from text.
            assert!(red(&dark, 2) < 40 && red(&light, 2) < 40);
            assert!(red(&dark, 260) < 40 && red(&light, 260) > 230);
            toggle();
            render(&surface);
            assert_eq!(w.get_appearance(), Appearance::Dark);
            assert_eq!(w.get_tab(), tab);
            assert_eq!(w.get_method(), method);
            assert_eq!(w.get_action(), action);
            if tab == 2 {
                assert_eq!(w.get_fields().row_data(0).unwrap().value, "draft");
            }
        }
        w.hide().unwrap();
    }

    #[test]
    fn file_and_signature_pages_route_each_button_to_its_action() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(2);
        assert!(w.get_method_labels().iter().map(|m| m.to_string()).eq(["age", "GnuPG", "OpenSSL"]));
        assert_eq!(
            w.get_actions().iter().map(|e| e.title.to_string()).collect::<Vec<_>>(),
            ["Encrypt", "Decrypt", "Recipients", "Metadata"]
        );
        for (tab, title, actions, labels, methods) in [
            (2, "Recipients", ["recipientExport", "recipientSet"], ["Export", "Set"],
             &["age", "gnupg", "openssl"][..]),
            (3, "Digital Signature", ["signatureCreate", "signatureVerify"], ["Sign", "Verify"],
             &["gnupg", "openssl"][..]),
        ] {
            w.invoke_change_tab(tab);
            let page = w.get_actions().iter().find(|e| e.title == title).unwrap();
            w.invoke_choose_action(page.name.clone());
            assert_eq!(w.get_method(), methods[0]);
            assert!(w.get_methods().iter().map(|m| m.to_string()).eq(methods.iter().copied()));
            w.invoke_choose_method("openssl".into());
            for i in [1, 0] {
                w.invoke_choose_variant(i);
                render(&surface);
                assert_eq!(w.get_page(), page.name);
                assert_eq!(w.get_heading(), title);
                assert_eq!(w.get_method(), "openssl");
                assert_eq!(w.get_action(), actions[i as usize]);
                assert_eq!(w.get_button_label(), labels[i as usize]);
                snapshot(&surface, actions[i as usize]);
            }
        }
        w.hide().unwrap();
    }

    #[test]
    fn main_window_renders_all_views_with_software_renderer() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        for (tab, name) in [
            (0, "vault"),
            (1, "directory"),
            (2, "file"),
            (3, "utilities"),
        ] {
            w.invoke_change_tab(tab);
            render(&surface);
            snapshot(&surface, name);
            let entries = w.get_actions();
            for item in entries.iter() {
                w.invoke_choose_action(item.name.clone());
                assert_eq!(w.get_action(), item.name);
                let spec = lurker_core::actions::Action::parse(&item.name)
                    .unwrap()
                    .spec();
                let methods = w.get_methods();
                for m in methods.iter() {
                    w.invoke_choose_method(m.clone());
                    let spec = if spec.group == "Keys" {
                        lurker_core::actions::Action::parse(&w.get_action())
                            .unwrap()
                            .spec()
                    } else {
                        spec
                    };
                    assert!(m == "Automatic" || spec.supports(&m));
                    for field in w.get_fields().iter() {
                        assert!(
                            field.key.starts_with(['@', '$']) || spec.accepts(&field.key),
                            "{} {}",
                            item.name,
                            field.key
                        );
                    }
                }
            }
        }
        w.invoke_change_tab(2);
        super::update(&w, 2, "private test value");
        w.invoke_change_tab(0);
        w.invoke_change_tab(2);
        assert!(w
            .get_fields()
            .iter()
            .all(|f| f.value != "private test value"));
        w.on_browse(|_| {});
        w.invoke_choose_type(2, "Recipient".into());
        assert_eq!(w.get_auth(), "Recipient");
        assert!(!choices::project(w.get_fields().iter().collect())
            .iter()
            .any(|f| f.kind == "secret"));
        let sample = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        dropped(&w, std::slice::from_ref(&sample));
        assert_eq!(
            w.get_fields().row_data(0).unwrap().value,
            sample.to_str().unwrap()
        );
        w.hide().unwrap();
    }
    fn settle(w: &MainWindow, surface: &Rc<MinimalSoftwareWindow>) {
        // Wait for real worker events without advancing the fake countdown
        // or treating a fixed number of renders as a filesystem deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        render(surface);
        while w.get_busy() || w.get_inspection_status() == "Reading metadata…" {
            let remaining = deadline
                .checked_duration_since(std::time::Instant::now())
                .expect("Desktop worker did not finish");
            let (events, _) = EVENT_QUEUED
                .wait_timeout_while(TEST_EVENTS.lock().unwrap(), remaining, |q| q.is_empty())
                .unwrap();
            assert!(!events.is_empty(), "No worker completion event");
            drop(events);
            render(surface);
        }
    }

    fn animate(surface: &Rc<MinimalSoftwareWindow>) {
        render(surface);
        TEST_CLOCK.set(TEST_CLOCK.get() + Duration::from_millis(400));
        render(surface);
    }

    fn key(w: &MainWindow, value: impl Into<slint::SharedString>) {
        use slint::platform::WindowEvent;
        let text = value.into();
        w.window()
            .dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        w.window().dispatch_event(WindowEvent::KeyReleased { text });
    }

    fn sample_session(method: &str, backend: &str, source: &str) -> lurker_core::ActiveVolume {
        serde_json::from_value(serde_json::json!({
            "mapper_name": "example", "mapper_path": "/example", "method": method,
            "source_path": source, "privilege_mode": "privileged", "backend": backend
        }))
        .unwrap()
    }

    #[test]
    #[cfg(not(target_os = "dragonfly"))]
    fn directory_open_close_use_shared_actions() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(1);
        for (action, label) in [("open", "Open"), ("close", "Close")] {
            assert!(w.get_actions().iter().any(|entry| entry.name == action && entry.title == label));
            w.invoke_choose_action(action.into());
            assert_eq!(w.get_action(), action);
            assert_eq!(w.get_heading(), format!("{label} directory"));
            assert_eq!(w.get_button_label(), format!("{label} directory"));
            let fields = w.get_fields();
            for (i, mut field) in fields.iter().enumerate() {
                if field.key == "@source" { field.value = "/example/ciphertext".into(); }
                if field.key == "@dest" { field.value = "/example/plaintext".into(); }
                fields.set_row_data(i, field);
            }
            let (args, _) = logic::prepare(action, "gocryptfs", fields.iter().collect(), false).unwrap();
            assert_eq!(args[0], action);
            lurker_core::actions::Request::parse(&args.into_iter().map(Into::into).collect::<Vec<_>>()).unwrap();
            render(&surface);
            snapshot(&surface, if action == "open" { "directory-open" } else { "directory-close" });
        }
        w.hide().unwrap();
    }

    #[test]
    fn session_action_buttons_use_open_close_and_only_split_open_offers_close() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        let activated = Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let events = activated.clone();
        w.on_session_activate(move |i, action| {
            assert_eq!(i, 0);
            events.borrow_mut().push(action.to_string());
        });
        for (kind, actions) in [
            (SessionKind::VaultFile, vec!["Open"]),
            (SessionKind::VaultFile, vec!["Close"]),
            (SessionKind::Directory, vec!["Open"]),
            (SessionKind::Directory, vec!["Close"]),
            (SessionKind::VaultFile, vec!["Open", "Close"]),
        ] {
            w.set_session_rows(logic::model(vec![SessionRow {
                kind, actions: logic::strings(actions.iter().copied()),
                source: "/example/session".into(), ..Default::default()
            }]));
            activated.borrow_mut().clear();
            render(&surface);
            snapshot(&surface, if actions.len() > 1 { "session-split" } else { actions[0] });
            click(&w, 1100., 260.);
            render(&surface);
            assert_eq!(*activated.borrow(), [actions[0]], "{actions:?}");
            if actions.len() == 2 {
                click(&w, 1150., 260.);
                render(&surface);
                assert_eq!(*activated.borrow(), ["Open"]);
                snapshot(&surface, "session-close-menu");
                key(&w, slint::platform::Key::DownArrow);
                key(&w, slint::platform::Key::Return);
                render(&surface);
                assert_eq!(*activated.borrow(), ["Open", "Close"]);
            }
        }
        w.hide().unwrap();
    }

    #[test]
    fn session_drafts_and_dialogs_are_shared_across_tabs() {
        use slint::platform::Key;
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        let row = |i| w.get_session_rows().row_data(i).unwrap();
        assert_eq!(row(0).kind, SessionKind::VaultFile);
        render(&surface);
        click(&w, 375., 260.);
        render(&surface);
        snapshot(&surface, "kinds");
        key(&w, Key::DownArrow);
        render(&surface);
        key(&w, Key::DownArrow);
        key(&w, Key::DownArrow);
        key(&w, Key::Return);
        render(&surface);
        assert_eq!(row(0).kind, SessionKind::Directory);
        click(&w, 605., 260.);
        key(&w, "/example/no");
        render(&surface);
        key(&w, "tes");
        render(&surface);
        assert_eq!(row(0).source, "/example/notes");
        w.invoke_session_activate(0, "remove".into());
        assert_eq!(w.get_session_rows().row_count(), 1);
        w.invoke_session_add();
        assert_eq!(w.get_session_rows().row_count(), 2);
        assert!(row(1).source.is_empty() && row(1).point.is_empty());
        w.invoke_session_edit(0, "point".into(), "/example/view".into());
        w.invoke_session_edit(1, "kind".into(), "Vault File".into());
        w.invoke_session_edit(1, "source".into(), "/example/box.hc".into());
        w.invoke_change_tab(1);
        assert_eq!(row(0).source, "/example/notes");
        assert_eq!(row(1).source, "/example/box.hc");
        assert_eq!(w.get_session_rows().row_count(), 2);
        click(&w, 1180., 260.);
        render(&surface);
        assert_eq!(w.get_detail_index(), 0);
        assert!(w.get_message().is_empty());
        snapshot(&surface, "draft-details");
        key(&w, Key::Escape);
        render(&surface);
        assert!(!w.get_details_open() && w.get_message().is_empty());
        click(&w, 1100., 332.);
        render(&surface);
        animate(&surface);
        assert!(w.get_session_dialog());
        assert_eq!(w.get_tab(), 1);
        assert_eq!(w.get_form_tab(), 0);
        assert_eq!(w.get_action(), "open");
        assert_eq!(w.get_fields().row_data(0).unwrap().value, "/example/box.hc");
        snapshot(&surface, "open-row");
        key(&w, Key::Escape);
        render(&surface);
        assert_eq!(w.get_action(), "session");
        if !cfg!(target_os = "dragonfly") {
            w.invoke_change_tab(0);
            w.invoke_session_activate(0, "Open".into());
            assert_eq!(w.get_form_tab(), 1);
            assert_eq!(w.get_action(), "open");
            assert!(w
                .get_fields()
                .iter()
                .any(|f| f.key == "@dest" && f.value == "/example/view"));
            w.invoke_cancel_dialog();
        }
        w.invoke_session_edit(1, "source".into(), "".into());
        assert!(row(1).source.is_empty());
        w.invoke_session_add();
        assert_eq!(w.get_session_rows().row_count(), 3);
        w.invoke_session_activate(2, "remove".into());
        w.invoke_session_activate(1, "remove".into());
        w.invoke_session_edit(0, "source".into(), "".into());
        w.invoke_session_activate(0, "remove".into());
        assert_eq!(w.get_session_rows().row_count(), 1);
        w.invoke_session_edit(0, "point".into(), "".into());
        render(&surface);
        click(&w, 1205., 260.);
        sessions::install(&w, vec![]);
        assert_eq!(w.get_session_rows().row_count(), 0);
        render(&surface);
        snapshot(&surface, "empty");
        w.invoke_session_add();
        assert_eq!(row(0).kind == SessionKind::VaultFile, w.get_tab() == 0);
        w.hide().unwrap();
    }

    #[test]
    fn live_session_rows_keep_identity_and_hide_details_until_requested() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        let mut vault = sample_session("luks2", "cryptsetup", "/example/accounts.hc");
        let mut folder = sample_session("gocryptfs", "gocryptfs", "/example/private");
        folder.mountpoint = Some("/example/open".into());
        w.invoke_session_edit(0, "source".into(), "/example/accounts.hc".into());
        w.invoke_session_add();
        vault.mountpoint = Some("/example/previous".into());
        sessions::install(&w, vec![vault.clone(), folder.clone()]);
        assert!(w.get_session_rows().row_data(0).unwrap().mounted);
        // Refresh after an external unmount. Do not reuse the former mountpoint.
        vault.mountpoint = None;
        sessions::install(&w, vec![vault.clone(), folder.clone()]);
        let unlocked = w.get_session_rows().row_data(0).unwrap();
        assert!(unlocked.point.is_empty());
        assert_eq!(unlocked.actions.iter().collect::<Vec<_>>(), ["Open", "Close"]);
        w.invoke_session_edit(0, "point".into(), "/example/new".into());
        assert_eq!(w.get_session_rows().row_data(0).unwrap().point, "/example/new");
        w.invoke_session_edit(0, "point".into(), "".into());
        assert_eq!(w.get_session_rows().row_count(), 3);
        assert_eq!(w.get_live_count(), 2);
        w.invoke_session_edit(0, "source".into(), "changed".into());
        assert_eq!(
            w.get_session_rows().row_data(0).unwrap().source,
            "/example/accounts.hc"
        );
        render(&surface);
        snapshot(&surface, "live");
        surface.set_size(PhysicalSize::new(920, 620));
        render(&surface);
        snapshot(&surface, "compact");
        surface.set_size(PhysicalSize::new(1280, 900));
        render(&surface);
        assert!(!w.get_details_open());
        w.invoke_session_activate(1, "details".into());
        assert!(w.get_details_open() && w.get_message().is_empty());
        assert_eq!(w.get_detail_index(), 1);
        render(&surface);
        snapshot(&surface, "details");
        w.invoke_session_activate(0, "details".into());
        assert_eq!(w.get_detail_index(), 0);
        surface.set_size(PhysicalSize::new(920, 620));
        render(&surface);
        snapshot(&surface, "compact-details");
        surface.set_size(PhysicalSize::new(1280, 900));
        w.invoke_session_activate(0, "details".into());
        assert!(!w.get_details_open());
        w.invoke_session_activate(0, "Open".into());
        render(&surface);
        assert!(w.get_dialog_live());
        assert_eq!(w.get_fields().row_count(), 2);
        assert!(w.get_fields().iter().any(|f| f.key == "@dest" && f.kind == "folder"));
        snapshot(&surface, "mount-row");
        w.invoke_cancel_dialog();
        if cfg!(target_os = "linux") {
            w.invoke_session_activate(0, "Replace Key".into());
            assert_eq!(w.get_method(), "luks2");
            assert_eq!(w.get_action(), "changeKey");
            w.invoke_cancel_dialog();
            let requested = Rc::new(std::cell::Cell::new(false));
            let flag = requested.clone();
            w.on_submit(move |confirmed| {
                assert!(!confirmed);
                flag.set(true);
            });
            w.invoke_session_activate(1, "Information".into());
            assert!(requested.get());
            assert_eq!(w.get_action(), "metadataDump");
            assert_eq!(w.get_method(), "gocryptfs");
            assert_eq!(
                w.get_fields().row_data(0).unwrap().value,
                "/example/private"
            );
            sessions::finish(&w, Ok("sample metadata".into()));
            assert_eq!(w.get_action(), "session");
            assert_eq!(w.get_result_heading(), "Information");
            w.invoke_dismiss();
            w.invoke_session_activate(1, "Backup".into());
            assert_eq!(w.get_method(), "gocryptfs");
            assert_eq!(w.get_action(), "metadataBackup");
            w.invoke_cancel_dialog();
        }
        vault.suspended = true;
        vault.mountpoint = Some("/example/accounts".into());
        sessions::install(&w, vec![vault, folder]);
        assert!(w.get_session_rows().row_data(0).unwrap().suspended);
        w.invoke_session_activate(0, "details".into());
        sessions::install(&w, vec![]);
        assert!(!w.get_details_open());
        assert_eq!(w.get_session_rows().row_count(), 1);
        w.hide().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sidebar_inspects_public_folder_metadata_and_rejects_late_results() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window_with_proxy(true);
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        let dir = tempfile::tempdir_in(crate::test_directory()).unwrap();
        std::fs::write(
            dir.path().join("gocryptfs.conf"),
            br#"{"Version":2,"EncryptedKey":"placeholder","ScryptObject":{"N":65536},"FeatureFlags":["HKDF"]}"#,
        ).unwrap();
        let folder = sample_session("gocryptfs", "gocryptfs", dir.path().to_str().unwrap());
        sessions::install(&w, vec![folder]);
        w.invoke_session_activate(0, "details".into());
        settle(&w, &surface);
        assert_eq!(w.get_inspection_status(), "");
        assert!(w
            .get_metadata_fields()
            .iter()
            .any(|f| f.label == "scrypt N" && f.value == "65536"));
        assert_eq!(w.get_slot_fields().row_count(), 0);
        render(&surface);
        snapshot(&surface, "folder-metadata");
        w.invoke_session_activate(0, "Information".into());
        w.invoke_session_activate(1, "details".into());
        let (events, _) = EVENT_QUEUED
            .wait_timeout_while(TEST_EVENTS.lock().unwrap(), Duration::from_secs(10), |q| {
                q.is_empty()
            })
            .unwrap();
        assert!(!events.is_empty());
        drop(events);
        render(&surface);
        assert_eq!(w.get_detail_index(), 1);
        assert_eq!(w.get_metadata_fields().row_count(), 0);
        assert_eq!(w.get_inspection_status(), "");
        w.hide().unwrap();
    }

    #[test]
    fn close_all_buttons_observe_countdown_escape_and_second_click() {
        use slint::platform::Key;
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        sessions::install(
            &w,
            vec![sample_session("luks2", "cryptsetup", "/example/box")],
        );
        let calls = Rc::new(RefCell::new(vec![]));
        let captured = calls.clone();
        w.on_close_all(move |force| captured.borrow_mut().push(force));
        let tick = |ms| {
            TEST_CLOCK.set(TEST_CLOCK.get() + Duration::from_millis(ms));
            render(&surface);
        };
        let force = || click(&w, 1175., 860.);
        render(&surface);
        snapshot(&surface, "ready");
        force();
        tick(0);
        assert_eq!(w.get_bulk_mode(), 2);
        tick(1200);
        snapshot(&surface, "force");
        key(&w, Key::Escape);
        tick(6000);
        assert_eq!(w.get_bulk_mode(), 0);
        assert!(calls.borrow().is_empty());
        force();
        tick(250);
        click(&w, 973., 860.);
        tick(5500);
        assert!(calls.borrow().is_empty());
        force();
        tick(0);
        force();
        tick(5500);
        assert_eq!(*calls.borrow(), [true]);
        force();
        tick(0);
        tick(4999);
        assert_eq!(*calls.borrow(), [true]);
        tick(1);
        assert_eq!(*calls.borrow(), [true, true]);
        tick(250);
        click(&w, 1025., 860.);
        tick(0);
        assert_eq!(w.get_bulk_mode(), 1);
        tick(2000);
        snapshot(&surface, "gentle");
        key(&w, Key::Escape);
        tick(5000);
        assert_eq!(w.get_bulk_mode(), 0);
        click(&w, 1025., 860.);
        tick(0);
        click(&w, 1025., 860.);
        tick(5000);
        assert_eq!(w.get_bulk_mode(), 0);
        click(&w, 1025., 860.);
        tick(4999);
        assert_eq!(*calls.borrow(), [true, true]);
        tick(1);
        assert_eq!(*calls.borrow(), [true, true, false]);
        w.hide().unwrap();
    }

    #[test]
    fn credential_selectors_keep_drafts_and_submit_only_the_visible_choice() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(0);
        // Use a deterministic two-credential form on every platform.
        w.set_action("addKey".into());
        w.set_group("Keys".into());
        w.set_methods(Default::default());
        w.set_fields(model(vec![
            choices::target(lurker_core::actions::Action::AddKey),
            choices::credential("Credential", false, Some("key-file")),
            choices::credential("Additional Credential", true, Some("new-key-file")),
        ]));
        update(&w, 0, "/vault");
        let weak = w.as_weak();
        w.on_browse(move |row| {
            let w = weak.unwrap();
            update(&w, row as usize, "/selected.key");
        });
        let fields = w.get_fields();
        w.invoke_choose_type(1, "Keyfile".into());
        w.invoke_browse(1);
        w.invoke_choose_type(2, "New Passphrase".into());
        render(&surface);
        snapshot(&surface, "credentials");
        let prepare = || logic::prepare("addKey", "luks2", fields.iter().collect(), false).unwrap();
        w.invoke_generate_into(2);
        let first = fields.row_data(2).unwrap().value;
        assert_eq!(first.len(), 43);
        w.invoke_generate_into(2);
        assert!(first != fields.row_data(2).unwrap().value);
        w.invoke_choose_type(1, "Passphrase".into());
        update(&w, 1, "draft");
        w.invoke_choose_type(2, "New Keyfile".into());
        w.invoke_browse(2);
        render(&surface);
        let (args, secrets) = prepare();
        assert!(args.iter().all(|v| v != "draft" && v != "--key-file"));
        assert!(args.iter().any(|v| v == "--new-key-file"));
        assert!(secrets.current.as_deref() == Some("draft") && secrets.new.is_none());
        w.on_browse(|_| panic!("switching back must reuse the selected path"));
        w.invoke_choose_type(1, "Keyfile".into());
        w.invoke_choose_type(2, "New Passphrase".into());
        render(&surface);
        let (args, secrets) = prepare();
        assert!(args.iter().any(|v| v == "--key-file"));
        assert!(args.iter().all(|v| v != "--new-key-file"));
        assert!(secrets.current.is_none() && secrets.new.as_ref().unwrap().len() == 43);
        update(&w, 1, "");
        assert_eq!(fields.row_data(1).unwrap().active, 0);
        assert!(fields.row_data(1).unwrap().value.is_empty());
        w.invoke_choose_type(1, "Passphrase".into());
        assert!(fields.row_data(1).unwrap().value == "draft");
        let mut field = fields.row_data(2).unwrap();
        assert!(choices::clear_credentials(&mut field));
        assert!(field.value.is_empty() && field.alternatives.iter().all(|o| o.draft.is_empty()));
        w.hide().unwrap();
    }

    #[test]
    fn split_field_menu_changes_type_and_clear_keeps_the_editor() {
        use slint::platform::Key;
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(2);
        w.invoke_choose_method("openssl".into());
        let weak = w.as_weak();
        w.on_browse(move |row| {
            assert_eq!(row, 2);
            update(&weak.unwrap(), row as usize, "/certificate");
        });
        render(&surface);
        snapshot(&surface, "split-field");
        assert_eq!(w.get_auth(), "Recipient");
        click(&w, 360., 492.);
        render(&surface);
        assert_eq!(w.get_fields().row_data(2).unwrap().value, "/certificate");
        click(&w, 460., 492.);
        render(&surface);
        snapshot(&surface, "split-menu");
        key(&w, Key::DownArrow);
        key(&w, Key::DownArrow);
        key(&w, Key::Return);
        render(&surface);
        assert_eq!(w.get_auth(), "Passphrase");
        click(&w, 360., 492.);
        key(&w, "sample");
        render(&surface);
        assert_eq!(w.get_fields().row_data(2).unwrap().value, "sample");
        click(&w, 1190., 492.);
        render(&surface);
        assert!(w.get_fields().row_data(2).unwrap().value.is_empty());
        assert_eq!(w.get_auth(), "Passphrase");
        w.invoke_generate_into(2);
        assert_eq!(w.get_fields().row_data(2).unwrap().value.len(), 43);
        w.invoke_choose_type(2, "Recipient".into());
        assert_eq!(w.get_fields().row_data(2).unwrap().value, "/certificate");
        w.hide().unwrap();
    }

    #[test]
    fn compact_file_editor_keeps_the_selected_secret_editable() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(2);
        w.on_browse(|_| {});
        surface.set_size(PhysicalSize::new(920, 620));
        for method in ["gnupg", "openssl"] {
            w.invoke_choose_method(method.into());
            w.invoke_choose_type(2, "Passphrase".into());
            render(&surface);
            snapshot(&surface, "compact-split");
            click(&w, 334., 492.);
            key(&w, "sample");
            render(&surface);
            assert_eq!(w.get_fields().row_data(2).unwrap().value, "sample");
            snapshot(&surface, method);
            w.invoke_choose_type(2, "Recipient".into());
            render(&surface);
            w.invoke_choose_type(2, "Passphrase".into());
            render(&surface);
            assert_eq!(w.get_fields().row_data(2).unwrap().value, "sample");
        }
        surface.set_size(PhysicalSize::new(1280, 900));
        w.hide().unwrap();
    }

    #[test]
    fn combined_file_credentials_follow_the_selected_method() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window();
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.on_browse(|_| {});
        w.invoke_change_tab(2);
        let row = |key: &str| w.get_fields().iter().position(|f| f.key == key).unwrap();
        let prepare = || logic::prepare("encrypt", &w.get_method(), w.get_fields().iter().collect(), false).unwrap();
        for method in ["gnupg", "openssl"] {
            w.invoke_choose_method(method.into());
            update(&w, 0, "/input");
            update(&w, 1, "/output");
            let options = w.get_fields().row_data(2).unwrap().alternatives;
            assert_eq!(options.row_data(2).unwrap().label, "Keyfile");
            w.invoke_choose_type(2, "Combined".into());
            assert_eq!(w.get_auth(), "Combined");
            update(&w, row("recipient"), "/recipient");
            let secret = row("$new");
            if method == "gnupg" {
                let field = w.get_fields().row_data(secret).unwrap();
                assert_eq!(field.alternatives.row_data(0).unwrap().label, "Keyfile");
                assert_eq!(field.alternatives.row_data(1).unwrap().label, "Passphrase");
                w.invoke_choose_type(secret as i32, "Keyfile".into());
                update(&w, secret, "/key");
                w.invoke_choose_type(secret as i32, "Passphrase".into());
            } else {
                assert_eq!(w.get_fields().row_data(secret).unwrap().label, "Passphrase");
                update(&w, row("key-file"), "/key");
            }
            update(&w, secret, "sample");
            render(&surface);
            snapshot(&surface, &format!("{method}-combined"));
            let (args, secrets) = prepare();
            assert!(args.windows(2).any(|v| v == ["--recipient", "/recipient"]));
            assert!(args.iter().any(|v| v == "--passphrase"));
            assert!(!args.iter().any(|v| v == "--passphrase-file" || v == "sample"));
            assert_eq!(secrets.new.as_deref(), Some("sample"));
            if method == "gnupg" {
                w.invoke_choose_type(secret as i32, "Keyfile".into());
                let (args, secrets) = prepare();
                assert!(args.windows(2).any(|v| v == ["--recipient", "/recipient"]));
                assert!(args.windows(2).any(|v| v == ["--passphrase-file", "/key"]));
                assert!(!args.iter().any(|v| v == "--passphrase"));
                assert!(secrets.new.is_none());
            } else {
                assert!(args.windows(2).any(|v| v == ["--key-file", "/key"]));
            }
        }
        w.hide().unwrap();
    }

    #[test]
    fn desktop_file_round_trip_uses_only_the_active_credential() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window_with_proxy(true);
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(2);
        w.on_browse(|_| {});
        let dir = tempfile::tempdir_in(crate::test_directory()).unwrap();
        let file = dir.path().join("source");
        let encrypted = dir.path().join("sample.age");
        let recovered = dir.path().join("restored");
        let bytes = b"Desktop round trip";
        std::fs::write(&file, bytes).unwrap();
        let secret = zeroize::Zeroizing::new(lurker_core::generate_passphrase().unwrap());
        for (action, source, target) in [
            ("encrypt", &file, &encrypted),
            ("decrypt", &encrypted, &recovered),
        ] {
            w.invoke_choose_action(action.into());
            w.invoke_choose_method("age".into());
            dropped(&w, std::slice::from_ref(source));
            update(&w, 1, target.to_str().unwrap());
            update(&w, 2, "/not-used");
            w.invoke_choose_type(2, "Passphrase".into());
            render(&surface);
            snapshot(&surface, action);
            update(&w, 2, &secret);
            w.invoke_submit(false);
            settle(&w, &surface);
            assert!(!w.get_error() && target.is_file(), "age {action} failed");
            let credential = w.get_fields().row_data(2).unwrap();
            assert!(
                credential.value.is_empty()
                    && credential.alternatives.iter().all(|a| a.draft.is_empty())
            );
            w.invoke_dismiss();
        }
        assert_eq!(std::fs::read(&recovered).unwrap(), bytes);
        assert_eq!(std::fs::read(&file).unwrap(), bytes);
        assert_ne!(std::fs::read(&encrypted).unwrap(), bytes);
        w.hide().unwrap();
    }

    #[test]
    fn utilities_generate_inline_and_switch_scopes_without_shredding() {
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window_with_proxy(true);
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        w.invoke_change_tab(navigation::UTILITIES);
        w.invoke_choose_action("generatePassphrase".into());
        render(&surface);
        snapshot(&surface, "generate");
        assert!(!w.get_can_drop());
        click(&w, 500., 330.);
        render(&surface);
        assert!(w.get_fields().row_data(1).unwrap().value.is_empty());
        key(&w, slint::platform::Key::Space);
        render(&surface);
        assert_eq!(w.get_fields().row_data(1).unwrap().value, "yes");
        update(&w, 0, "32");
        for i in [1, 2, 4] {
            update(&w, i, "");
        }
        let mut last = slint::SharedString::default();
        for _ in 0..2 {
            w.invoke_submit(false);
            settle(&w, &surface);
            assert!(w.get_message().is_empty());
            let result = w.get_generated();
            assert!(result.len() == 32 && result.bytes().all(|n| n.is_ascii_digit()));
            assert!(result != last);
            last = result;
        }
        click(&w, 722., 215.);
        render(&surface);
        assert_eq!(w.get_action(), "generateKeyFile");
        assert!(w.get_generated().is_empty());
        let dir = tempfile::tempdir_in(crate::test_directory()).unwrap();
        let key = dir.path().join("key");
        update(&w, 0, key.to_str().unwrap());
        w.invoke_submit(false);
        settle(&w, &surface);
        assert_eq!(key.metadata().unwrap().len(), 32);
        w.invoke_dismiss();
        w.invoke_choose_action("generateKeyPair".into());
        assert_eq!(w.get_method(), "age");
        assert!(w.get_fields().iter().any(|f| f.key == "output"));
        for action in ["benchmark", "check"] {
            w.invoke_choose_action(action.into());
            w.invoke_choose_scope(2);
            assert_eq!(w.get_method(), "age");
            assert_eq!(w.get_can_drop(), action == "check");
        }
        w.hide().unwrap();
    }

    #[test]
    fn shredder_only_runs_once_after_a_live_confirmation() {
        use slint::platform::WindowEvent;
        use std::fs;
        let _guard = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let surface = setup_test_window_with_proxy(true);
        let w = MainWindow::new().unwrap();
        bind(&w);
        w.show().unwrap();
        let dir = tempfile::tempdir_in(crate::test_directory()).unwrap();
        let file = dir.path().join("sample");
        fs::write(&file, b"original").unwrap();
        let tick = || {
            TEST_CLOCK.set(TEST_CLOCK.get() + Duration::from_secs(1));
            slint::platform::update_timers_and_animations();
        };
        w.invoke_change_tab(navigation::UTILITIES);
        assert!(w.get_can_drop());
        dropped(&w, std::slice::from_ref(&file));
        settle(&w, &surface);
        assert!(w.get_selected_file().contains("8 bytes"));
        assert_eq!(w.get_countdown(), 0);
        w.invoke_choose_action("shred".into());
        for cancel in ["button", "escape", "close"] {
            w.invoke_submit(false);
            render(&surface);
            assert_eq!(w.get_countdown(), 10);
            assert!(w.get_message().contains("cannot be undone"));
            tick();
            assert_eq!(w.get_countdown(), 9);
            match cancel {
                "button" => click(&w, 760., 608.),
                "escape" => w.window().dispatch_event(WindowEvent::KeyPressed {
                    text: slint::platform::Key::Escape.into(),
                }),
                _ => w.window().dispatch_event(WindowEvent::CloseRequested),
            }
            assert_eq!(w.get_countdown(), 0, "{cancel}");
            w.invoke_submit(true);
            assert!(!w.get_busy());
            assert_eq!(fs::read(&file).unwrap(), b"original");
            w.show().unwrap();
            render(&surface);
        }
        w.invoke_choose_action("scramble".into());
        w.invoke_submit(false);
        render(&surface);
        click(&w, 850., 608.);
        w.invoke_submit(true);
        settle(&w, &surface);
        assert!(!w.get_error());
        let bytes = fs::read(&file).unwrap();
        assert_eq!(bytes.len(), 8);
        assert_ne!(bytes, b"original");
        w.invoke_dismiss();
        w.invoke_choose_action("shred".into());
        dropped(&w, std::slice::from_ref(&file));
        settle(&w, &surface);
        w.invoke_submit(false);
        render(&surface);
        for _ in 0..9 {
            tick();
        }
        assert_eq!(w.get_countdown(), 1);
        assert_eq!(fs::read(&file).unwrap(), bytes);
        tick();
        settle(&w, &surface);
        assert!(!file.exists());
        assert!(!w.get_error());
        assert_eq!(w.get_countdown(), 0);
        w.hide().unwrap();
    }

    #[test]
    fn catalog_covers_all_tabs_and_platforms() {
        let mut visible = std::collections::HashSet::new();
        for os in [
            "linux",
            "macos",
            "netbsd",
            "openbsd",
            "freebsd",
            "dragonfly",
        ] {
            for tab in 0..4 {
                for entry in navigation::actions(tab, os) {
                    let page = if matches!(entry.group, "Keys" | "Metadata") {
                        entry.group
                    } else {
                        entry.name
                    };
                    visible.insert((tab, page));
                }
            }
        }
        assert!(!visible.contains(&(0, "suspend")));
        assert!(!visible.contains(&(0, "resume")));
        assert!(!visible.contains(&(0, "mount")));
        assert!(!visible.contains(&(0, "unmount")));
        for (tab, count) in [(0, 6), (1, 6), (2, 4), (3, 6)] {
            assert_eq!(visible.iter().filter(|(t, _)| *t == tab).count(), count);
        }
    }
}
