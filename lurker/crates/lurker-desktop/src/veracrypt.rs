//! The VeraCrypt console owns its interactive prompts. Give the shared
//! maintenance action a private terminal and forward only explicit replies.
use crate::MainWindow;
use lurker_core::{
    actions::{Action, Request, Route, Secrets},
    VolumeType,
};
use slint::ComponentHandle;
use std::{
    fs::File,
    io::{self, IsTerminal, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    process::Command,
    ptr,
    sync::mpsc::{self, Receiver, TryRecvError},
    thread,
};
use zeroize::Zeroizing;

const WORKER: &str = "--desktop-veracrypt-console";

pub fn interactive(req: &Request) -> bool {
    req.method() == Some("veracrypt")
        && (req.action == Action::ChangeKey
            || cfg!(target_os = "dragonfly") && req.action == Action::TestKey)
}

// Run before starting Slint, in a separate unprivileged copy of the desktop.
// Never attach the application itself to a terminal or start the Lurker CLI.
pub fn worker() -> Option<Result<(), String>> {
    let mut args = std::env::args_os().skip(1);
    if args.next()? != WORKER {
        return None;
    }
    Some((|| {
        if lurker_core::effective_uid() == 0 || !io::stdin().is_terminal() {
            return Err("The VeraCrypt dialog needs a login-user terminal.".into());
        }
        let req = Request::parse(&args.collect::<Vec<_>>()).map_err(|e| e.message)?;
        let secrets = Secrets {
            interactive: true,
            current: None,
            new: None,
            confirmed: false,
        };
        if !interactive(&req)
            || req.needs_confirmation()
            || !matches!(
                req.route(&secrets).map_err(|e| e.message)?,
                Route::Native(VolumeType::Veracrypt)
            )
        {
            return Err("Invalid desktop console request.".into());
        }
        // SAFETY: stdin is the worker's tty. login_tty creates a new session
        // and redirects this single-threaded worker's standard streams.
        if unsafe { libc::login_tty(0) } != 0 {
            return Err("Cannot attach the VeraCrypt terminal.".into());
        }
        req.run_native(VolumeType::Veracrypt, &secrets)
            .map(|_| ())
            .map_err(|e| e.message)
    })())
}

fn terminal() -> io::Result<(File, File)> {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty initializes both descriptors on success. No name
    // buffer is supplied. Each descriptor is transferred to one File.
    unsafe {
        if libc::openpty(
            &mut master,
            &mut slave,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
        ) != 0
        {
            return Err(io::Error::last_os_error());
        }
        let pair = (File::from_raw_fd(master), File::from_raw_fd(slave));
        for fd in [master, slave] {
            if libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(pair)
    }
}

fn disable_echo(tty: &File) -> io::Result<()> {
    let fd = tty.as_raw_fd();
    let mut attrs = std::mem::MaybeUninit::uninit();
    // SAFETY: tty remains live. Only use the returned termios on success.
    unsafe {
        if libc::tcgetattr(fd, attrs.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attrs = attrs.assume_init();
        attrs.c_lflag &= !(libc::ECHO | libc::ECHONL);
        if libc::tcsetattr(fd, libc::TCSANOW, &attrs) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

enum Reply {
    Current,
    New,
    Typed(Zeroizing<String>),
}

fn relay(
    mut command: Command,
    secrets: Secrets,
    replies: Receiver<Reply>,
    output: impl Fn(String),
) -> io::Result<bool> {
    let (mut master, tty) = terminal()?;
    disable_echo(&tty)?;
    let mut child = command
        .stdin(tty.try_clone()?)
        .stdout(tty.try_clone()?)
        .stderr(tty.try_clone()?)
        .spawn()?;
    drop(command);
    let result = (|| {
        let mut poll = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: the pollfd and master stay live throughout this call.
            if unsafe { libc::poll(&mut poll, 1, 60) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if poll.revents & libc::POLLIN != 0 {
                let mut buf = [0; 2048];
                let n = master.read(&mut buf)?;
                if n > 0 {
                    output(
                        String::from_utf8_lossy(&buf[..n])
                            .chars()
                            .filter(|c| *c == '\n' || !c.is_control())
                            .collect(),
                    );
                    continue;
                }
            }
            if let Some(status) = child.try_wait()? {
                return Ok(status.success());
            }
            let reply = match replies.try_recv() {
                Ok(input) => input,
                Err(TryRecvError::Empty) => continue,
                Err(TryRecvError::Disconnected) => return Err(io::ErrorKind::Interrupted.into()),
            };
            let text = match &reply {
                Reply::Current => secrets.current.as_deref(),
                Reply::New => secrets.new.as_deref(),
                Reply::Typed(text) => Some(text.as_str()),
            };
            if let Some(text) = text {
                if text.chars().any(char::is_control) {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                disable_echo(&tty)?;
                master.write_all(text.as_bytes())?;
                master.write_all(b"\n")?;
            }
        }
    })();
    drop(master); // Hang up this terminal on cancellation.
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub fn start(window: &MainWindow, args: Vec<String>, secrets: Secrets) {
    let (tx, rx) = mpsc::channel();
    window.set_console_active(true);
    window.set_console_output("".into());
    window.set_console_current(secrets.current.is_some());
    window.set_console_new(secrets.new.is_some());
    let sender = std::cell::RefCell::new(Some(tx));
    window.on_console_reply(move |choice, text| {
        let input = match choice.as_str() {
            "current" => Reply::Current,
            "new" => Reply::New,
            "typed" => Reply::Typed(Zeroizing::new(text.to_string())),
            _ => {
                sender.take();
                return;
            }
        };
        if let Some(tx) = sender.borrow().as_ref() {
            let _ = tx.send(input);
        }
    });
    let weak = window.as_weak();
    thread::spawn(move || {
        let result = std::env::current_exe().and_then(|exe| {
            let mut command = Command::new(exe);
            command.arg(WORKER).args(args);
            relay(command, secrets, rx, |chunk| {
                let _ = weak.upgrade_in_event_loop(move |w| {
                    let mut display = w.get_console_output().to_string();
                    display.push_str(&chunk);
                    if display.len() > 8192 {
                        display.drain(..display.ceil_char_boundary(display.len() - 8192));
                    }
                    w.set_console_output(display.into());
                });
            })
        });
        let _ = weak.upgrade_in_event_loop(move |w| {
            w.set_console_active(false);
            w.set_busy(false);
            w.on_console_reply(|_, _| {});
            let output = w.get_console_output();
            w.set_console_output("".into());
            crate::sessions::finish(
                &w,
                match result {
                    Ok(true) => Ok(format!("VeraCrypt finished.\n{output}")),
                    Ok(false) => Err(format!("VeraCrypt did not complete.\n{output}")),
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                        Err("VeraCrypt dialog cancelled.".into())
                    }
                    Err(e) => Err(format!("VeraCrypt dialog failed. {e}")),
                },
            );
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn terminal_delivers_only_requested_replies_without_echo() {
        let (tx, rx) = mpsc::channel();
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "test -t 0 && printf 'Answer?' && read -r a && test \"$a\" = sample",
        ]);
        let sent = std::cell::Cell::new(false);
        let secrets = Secrets {
            new: Some("sample".into()),
            current: None,
            interactive: false,
            confirmed: false,
        };
        assert!(relay(command, secrets, rx, |s| {
            assert_eq!(s, "Answer?");
            assert!(!sent.replace(true));
            tx.send(Reply::New).unwrap();
        })
        .unwrap());
        assert!(sent.get());
    }
}
