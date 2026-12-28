//! Only the OpenBSD CryFS port emits this fixed diagnostic. The marker is
//! advisory. It never establishes mount ownership or permits cleanup.
use super::*;

fn fields(line: &str) -> Option<(&str, u8)> {
    let (stage, number) = line
        .strip_prefix("LURKER_CRYFS_FAILURE ")?
        .split_once(' ')?;
    if !matches!(
        stage,
        "prepare"
            | "spawn"
            | "confinement"
            | "config"
            | "basedirs"
            | "device"
            | "fuse"
            | "authorization"
            | "fuse-main"
    ) {
        return None;
    }
    let error = number.parse::<u8>().ok()?;
    (number == error.to_string()).then_some((stage, error))
}

pub(super) fn capture(stderr: Vec<u8>, secret: &[u8]) -> String {
    let clean = diagnostic(stderr, secret);
    let mut markers = clean.split_inclusive('\n').filter_map(|line| {
        let line = line.strip_suffix('\n')?;
        fields(line).map(|_| line)
    });
    match (markers.next(), markers.next()) {
        (Some(marker), None) => marker.to_owned(),
        _ => String::new(),
    }
}

pub(super) fn before_launch(dir: &Path, stage: &str, errno: Option<i32>) -> AppResult<()> {
    write_record(
        dir,
        "backend-result.json",
        &BackendResult {
            code: None,
            signal: None,
            closed_ack: false,
            managed_failure: None,
            diagnostic: format!("LURKER_CRYFS_FAILURE {stage} {}", errno.unwrap_or_default()),
        },
    )
}

// OpenBSD can report a child as dead before a birth identity is available.
// Only waitpid on the original child proves exit. Do not wait for inherited
// pipe writers, send credentials or infer any authority from this result.
pub(super) fn early_exit(dir: &Path, child: &mut Child, secret: &[u8]) -> AppResult<()> {
    let Some(status) = child
        .try_wait()
        .map_err(|e| AppError::io("Inspect early CryFS exit", e))?
    else {
        return Ok(());
    };
    let mut diagnostic = String::new();
    if let Some(pipe) = child.stderr.take() {
        let fd = pipe.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0 {
            diagnostic = capture(collect(pipe.take(OUTPUT_LIMIT as u64), None), secret);
        }
    }
    write_record(
        dir,
        "backend-result.json",
        &BackendResult {
            code: status.code(),
            signal: status.signal(),
            closed_ack: false,
            managed_failure: None,
            diagnostic,
        },
    )
}

pub(in crate::folder) fn message(dir: &Path) -> String {
    let record = read_record::<BackendResult>(dir, "backend-result.json")
        .ok()
        .flatten();
    let mut stage = "unknown";
    let mut status = String::from("unavailable");
    let mut error = 0;
    if let Some(ref result) = record {
        let details = fields(&result.diagnostic);
        match (result.code, result.signal) {
            (Some(code @ 0..=255), None) => {
                status = format!("exit {code}");
                if let Some((name, number)) =
                    details.filter(|(name, _)| !matches!(*name, "spawn" | "prepare"))
                {
                    stage = name;
                    error = number;
                }
            }
            (None, Some(signal @ 1..=127)) => status = format!("signal {signal}"),
            (None, None) => {
                if let Some((name @ ("prepare" | "spawn"), number)) = details {
                    stage = name;
                    error = number;
                }
            }
            _ => {}
        }
    }
    let errno = if error == 0 {
        "unavailable".to_owned()
    } else {
        error.to_string()
    };
    format!("OpenBSD CryFS stage {stage}, backend {status}, errno {errno}.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_complete_unique_port_markers_and_drops_backend_text() {
        let valid = "LURKER_CRYFS_FAILURE basedirs 13";
        let text = format!("secret /private/vault\n{valid}\nkey material\n");
        assert_eq!(capture(text.into_bytes(), b"secret"), valid);
        for invalid in [
            valid.to_owned(),
            format!("{valid}\n{valid}\n"),
            format!("{valid} /private\n"),
            "LURKER_CRYFS_FAILURE /private 13\n".to_owned(),
            "LURKER_CRYFS_FAILURE config -1\n".to_owned(),
            "LURKER_CRYFS_FAILURE device 999\n".to_owned(),
            "LURKER_CRYFS_FAILURE device 001\n".to_owned(),
        ] {
            assert!(capture(invalid.into_bytes(), b"secret").is_empty());
        }
        assert!(capture(format!("{valid}\n").into_bytes(), b"basedirs").is_empty());
    }

    #[test]
    fn reaped_early_child_retains_its_confinement_failure() {
        let dir = crate::temporary_fixture().unwrap();
        let mut child = Command::new("/bin/sh")
            .args([
                "-c",
                "echo 'LURKER_CRYFS_FAILURE confinement 13' >&2; exit 64",
            ])
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        early_exit(dir.path(), &mut child, b"secret").unwrap();
        assert_eq!(
            message(dir.path()),
            "OpenBSD CryFS stage confinement, backend exit 64, errno 13."
        );
    }

    #[test]
    fn startup_distinguishes_backend_status_from_monitor_and_never_quotes_output() {
        let dir = crate::temporary_fixture().unwrap();
        assert_eq!(
            message(dir.path()),
            "OpenBSD CryFS stage unknown, backend unavailable, errno unavailable."
        );
        before_launch(dir.path(), "spawn", Some(13)).unwrap();
        assert_eq!(
            message(dir.path()),
            "OpenBSD CryFS stage spawn, backend unavailable, errno 13."
        );
        for (code, signal, diagnostic, expected) in [
            (
                Some(1),
                None,
                "LURKER_CRYFS_FAILURE basedirs 13",
                "basedirs, backend exit 1, errno 13.",
            ),
            (
                Some(26),
                None,
                "LURKER_CRYFS_FAILURE fuse-main 0",
                "fuse-main, backend exit 26, errno unavailable.",
            ),
            (
                Some(11),
                None,
                "LURKER_CRYFS_FAILURE config 0",
                "config, backend exit 11, errno unavailable.",
            ),
            (
                Some(0),
                None,
                "secret /private/vault",
                "unknown, backend exit 0, errno unavailable.",
            ),
            (
                None,
                Some(9),
                "secret",
                "unknown, backend signal 9, errno unavailable.",
            ),
        ] {
            write_record(
                dir.path(),
                "backend-result.json",
                &BackendResult {
                    code,
                    signal,
                    closed_ack: false,
                    managed_failure: None,
                    diagnostic: diagnostic.into(),
                },
            )
            .unwrap();
            assert_eq!(
                message(dir.path()),
                format!("OpenBSD CryFS stage {expected}")
            );
        }
    }
}
