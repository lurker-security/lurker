mod cli;
#[cfg(not(target_os = "macos"))]
mod session_close;

fn main() {
    if let Some(code) = lurker_core::run_macos_filesystem_supervisor_if_requested() {
        std::process::exit(code);
    }
    if let Some(code) = lurker_core::run_folder_supervisor_if_requested() {
        std::process::exit(code);
    }
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if let Err(e) = cli::run(&args) {
        eprintln!("lurker: {}", e.message);
        std::process::exit(e.exit_code)
    }
}
