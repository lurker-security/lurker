use super::{common::io_error, on_platform, Action::*, Request, Route, Secrets};
use crate::{file_crypto::FileBackend, AppError, AppResult, CommandAction, VolumeType};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Instant,
};

type Run<'a> = dyn FnMut(CommandAction) -> AppResult<()> + 'a;
fn operation(req: &Request, secrets: &Secrets, run: &mut Run) -> AppResult<()> {
    let Route::Storage(command) = req.route(secrets)? else {
        return Err(AppError::new("Expected a storage method."));
    };
    run(command)
}

fn mounted<T>(
    req: &Request,
    secrets: &Secrets,
    run: &mut Run,
    job: impl FnOnce(&Path, &mut Run) -> AppResult<T>,
) -> AppResult<T> {
    // Never recursively delete a mountpoint, even after a partial mount.
    let parent = if cfg!(target_os = "linux") {
        crate::paths::runtime()?
    } else {
        crate::temporary_directory().map_err(io_error)?
    };
    let path = tempfile::Builder::new()
        .prefix("lurker-view-")
        .tempdir_in(parent)
        .map_err(io_error)?
        .keep();
    let mut mount = req.clone();
    mount.action = Mount;
    mount.paths.push(path.clone());
    if let Err(e) = operation(&mount, secrets, run) {
        let _ = fs::remove_dir(&path);
        return Err(e);
    }
    let outcome = job(&path, run);
    let mut close = req.clone();
    close.action = if req.method().and_then(super::volume_type).is_some_and(VolumeType::is_directory) {
        Unmount
    } else {
        Close
    };
    close.options.retain(|k, _| k == "method");
    if let Err(error) = operation(&close, &Secrets::default(), run) {
        return Err(AppError::new(format!(
            "Close failed. Check the session at {}. {error} {}",
            path.display(),
            outcome.err().map(|e| e.message).unwrap_or_default()
        )));
    }
    if path.exists() {
        fs::remove_dir(&path).map_err(io_error)?
    }
    outcome
}

fn read_file(path: &Path) -> AppResult<File> {
    let f = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io_error)?;
    if !f.metadata().map_err(io_error)?.is_file() {
        return Err(AppError::new("Expected a regular benchmark file."));
    }
    Ok(f)
}
fn verify(a: &Path, b: &Path) -> AppResult<()> {
    let mut a = read_file(a)?;
    let mut b = read_file(b)?;
    let mut left = vec![0; 65536];
    let mut right = vec![0; 65536];
    loop {
        let n = a.read(&mut left).map_err(io_error)?;
        b.read_exact(&mut right[..n]).map_err(io_error)?;
        if left[..n] != right[..n] || (n == 0 && b.read(&mut right).map_err(io_error)? != 0) {
            return Err(AppError::new("Copied data did not verify."));
        }
        if n == 0 {
            return Ok(());
        }
    }
}
fn tool(method: &str) -> &str {
    match method {
        "age" => "embedded",
        "gnupg" => "gpg",
        "luks1" if cfg!(target_os = "dragonfly") => "cryptsetup",
        "luks1" | "luks2" if cfg!(target_os = "linux") => "cryptsetup or lurker-luks",
        "luks1" | "luks2" => "cryptsetup",
        "veracrypt" if cfg!(target_os = "dragonfly") => "tcplay",
        "veracrypt" if cfg!(target_os = "linux") => "cryptsetup or Lurker userspace helpers",
        "veracrypt" if cfg!(target_os = "macos") => "private VeraCrypt backend and macFUSE",
        "gocryptfs" | "cryfs" | "cryptomator" if cfg!(target_os = "macos") => {
            "bundled directory engine and FUSE-T with FSKit"
        }
        "veracrypt" => "private VeraCrypt backend",
        "apple" => "hdiutil",
        "cgd" => "cgdconfig",
        "softraid" | "raid1c" => "bioctl",
        "cryptomator" => "lurker-cryptomator",
        other => other,
    }
}
pub fn availability(method: &str) -> Result<(), String> {
    if !on_platform(method, std::env::consts::OS) {
        return Err("Unsupported host".into());
    }
    match method {
        "age" => return Ok(()),
        "gnupg" | "openssl" => return crate::file_crypto::available(method).map_err(|e| e.message),
        "gocryptfs" | "cryfs" | "cryptomator" => {
            return crate::folder::mount_program(super::volume_type(method).unwrap())
                .map(|_| ())
                .map_err(|e| e.message)
        }
        #[cfg(target_os = "macos")]
        "veracrypt" => {
            return crate::macos::require_veracrypt()
                .map(|_| ())
                .map_err(|e| e.message)
        }
        #[cfg(any(target_os = "openbsd", target_os = "freebsd", target_os = "dragonfly"))]
        "veracrypt" => {
            return crate::bsd::veracrypt_program()
                .map(|_| ())
                .map_err(|e| e.message)
        }
        #[cfg(target_os = "linux")]
        "luks1" | "luks2" | "veracrypt" => {
            return crate::trusted_system_executable("cryptsetup")
                .map(|_| ())
                .or_else(|_| {
                    crate::userspace::readiness(super::volume_type(method).unwrap(), false)
                })
                .map_err(|e| e.message)
        }
        _ => (),
    }
    crate::trusted_system_executable(tool(method))
        .map(|_| ())
        .map_err(|e| e.message)
}
fn request(name: &str, method: &str, paths: Vec<PathBuf>, options: &[&str]) -> AppResult<Request> {
    let mut args = vec![name.into(), "--method".into(), method.into()];
    args.extend(options.iter().map(Into::into));
    let mut req = Request::parse(
        &[
            args,
            paths.into_iter().map(|p| p.into_os_string()).collect(),
        ]
        .concat(),
    )?;
    req.color = crate::ColorMode::Never;
    Ok(req)
}

fn bench(method: &str, run: &mut Run) -> AppResult<Value> {
    let dir = crate::temporary_fixture().map_err(io_error)?;
    let plain = dir.path().join("sample");
    let encrypted = dir.path().join("encrypted");
    let output = dir.path().join("recovered");
    let size = 4 * 1024 * 1024;
    let mut data = vec![0; size];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut data))
        .map_err(io_error)?;
    fs::write(&plain, &data).map_err(io_error)?;
    let secret = crate::generate_passphrase()?;
    let mut secrets = Secrets {
        new: Some(secret.clone()),
        current: Some(secret),
        ..Default::default()
    };
    let start = Instant::now();
    if let Some(backend) = FileBackend::parse(method) {
        for (action, from, to) in [
            ("encrypt", &plain, &encrypted),
            ("decrypt", &encrypted, &output),
        ] {
            request(
                action,
                method,
                vec![from.clone(), to.clone()],
                &["--passphrase"],
            )?
            .run_file(backend, &secrets)?;
        }
        verify(&plain, &output)?;
    } else {
        let kind = super::volume_type(method).unwrap();
        if kind == VolumeType::Raid1c {
            return Err(AppError::new(
                "Benchmark needs two independent RAID members.",
            ));
        }
        let mut create = request(
            "create",
            method,
            vec![encrypted],
            if kind.is_directory() {
                &[]
            } else {
                &["--size", "512MiB"]
            },
        )?;
        operation(
            &create,
            &Secrets {
                new: secrets.new.take(),
                current: None,
                ..Default::default()
            },
            run,
        )?;
        create.options.remove("size");
        let work = dir.keep(); // Retain backing storage if closing a view fails.
        mounted(
            &create,
            &Secrets {
                current: secrets.current.take(),
                new: None,
                ..Default::default()
            },
            run,
            |view, _| {
                let path = view.join("sample");
                let mut f = File::create_new(&path).map_err(io_error)?;
                f.write_all(&data)
                    .and_then(|_| f.sync_all())
                    .map_err(io_error)?;
                drop(f);
                verify(&plain, &path)
            },
        )?;
        fs::remove_dir_all(work).map_err(io_error)?;
    }

    let seconds = start.elapsed().as_secs_f64();
    Ok(
        json!({"method":method,"host":std::env::consts::OS,"workload":"4 MiB round trip including setup and verification","seconds":seconds,"MiB_per_second":8.0/seconds}),
    )
}
impl Request {
    pub fn benchmark(
        &self,
        mut run: impl FnMut(CommandAction) -> AppResult<()>,
    ) -> AppResult<String> {
        let mut rows = Vec::new();
        for method in Benchmark
            .spec()
            .methods
            .split_whitespace()
            .filter(|m| self.method().is_none_or(|chosen| chosen == *m))
        {
            let ready = availability(method);
            if self.method().is_none() && ready.is_err() {
                continue;
            }
            let result = ready
                .map_err(AppError::new)
                .and_then(|_| bench(method, &mut run));
            rows.push(match result {
                Ok(data) => data,
                Err(e) if self.method().is_some() => return Err(e),
                Err(e) => json!({"method":method,"error":e.message}),
            });
        }
        if self.has("json") {
            Ok(Value::Array(rows).to_string())
        } else {
            Ok(rows
                .iter()
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }
}
