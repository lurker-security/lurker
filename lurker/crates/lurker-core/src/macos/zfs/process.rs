//! Bounded output collection for native ZFS. sudo can outlive its caller,
//! and descendants can inherit either output stream.
use crate::{AppError, AppResult};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const LIMIT: usize = 16 * 1024 * 1024;

pub(super) fn output(command: &mut Command, timeout: Duration) -> AppResult<Output> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| AppError::io("Launch native ZFS command", e))?;
    let result = collect(&mut child, timeout);
    if result.is_err() {
        // Closing the empty stdin pipe cancels creation inside the authorized
        // supervisor even when our login UID cannot signal a root process.
        drop(child.stdin.take());
        if matches!(child.try_wait(), Ok(None)) {
            // SAFETY: this child is unreaped. Only its own PID is signalled.
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            let start = Instant::now();
            while start.elapsed() < Duration::from_secs(3) {
                if !matches!(child.try_wait(), Ok(None)) {
                    return result;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            // Never send SIGKILL through sudo. The creator owns the worker's
            // process group, and recovery requires the creator lock to be free.
            std::thread::spawn(move || drop(child.wait()));
        }
    }
    result
}

fn collect(child: &mut Child, timeout: Duration) -> AppResult<Output> {
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut fds = [stdout.as_raw_fd(), stderr.as_raw_fd()].map(|fd| libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    });
    let start = Instant::now();
    while start.elapsed() < timeout {
        if fds.iter().all(|fd| fd.fd < 0) {
            if let Some(status) = child
                .try_wait()
                .map_err(|e| AppError::io("Wait for ZFS", e))?
            {
                return Ok(Output {
                    status,
                    stdout: out,
                    stderr: err,
                });
            }
        }
        // SAFETY: both pollfd entries refer to live pipes or are disabled.
        if unsafe { libc::poll(fds.as_mut_ptr(), 2, 25) } < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(AppError::io("Poll native ZFS output", e));
        }
        drain(&mut fds[0], &mut stdout, &mut out)?;
        drain(&mut fds[1], &mut stderr, &mut err)?;
    }
    Err(AppError::new(
        "Native ZFS command timed out. Check the retained session before retrying.",
    ))
}

fn drain(fd: &mut libc::pollfd, pipe: &mut impl Read, data: &mut Vec<u8>) -> AppResult<()> {
    if fd.fd >= 0 && fd.revents != 0 {
        let mut chunk = [0; 16384];
        match pipe.read(&mut chunk) {
            Ok(0) => fd.fd = -1,
            Ok(n) if data.len() + n <= LIMIT => data.extend_from_slice(&chunk[..n]),
            Ok(_) => return Err(AppError::new("Native ZFS output exceeds its safety limit.")),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
            Err(e) => return Err(AppError::io("Read native ZFS output", e)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_status_and_both_full_streams_survive() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "i=0; while [ $i -lt 8192 ]; do echo 0123456789abcdef; echo fedcba9876543210 >&2; i=$((i+1)); done; exit 8"]);
        let result = output(&mut command, Duration::from_secs(10)).unwrap();
        assert_eq!(result.status.code(), Some(8));
        assert_eq!(result.stdout, b"0123456789abcdef\n".repeat(8192));
        assert_eq!(result.stderr, b"fedcba9876543210\n".repeat(8192));
    }

    #[test]
    fn timeout_also_applies_after_output_closes() {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "exec 1>&- 2>&-; exec /bin/sleep 10"]);
        let start = Instant::now();
        let error = output(&mut command, Duration::from_millis(100)).unwrap_err();
        assert!(error.message.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(3));
    }
}
