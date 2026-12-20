use super::{common::io_error, on_platform, Action::*, Request, Route, Secrets, ACTIONS};
use crate::{file_crypto::FileBackend, AppError, AppResult, CommandAction, VolumeType};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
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
    let path = tempfile::Builder::new()
        .prefix("lurker-view-")
        .tempdir()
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
    close.action = Unmount;
    close.options.retain(|k, _| k == "method");
    close.paths = vec![path.clone()];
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
        return Err(AppError::new("Only regular files can be migrated."));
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
fn copy_tree(source: &Path, dest: &Path) -> AppResult<u64> {
    let mut files = 0;
    let dev = fs::metadata(source).map_err(io_error)?.dev();
    for entry in fs::read_dir(source).map_err(io_error)? {
        let entry = entry.map_err(io_error)?;
        let src = entry.path();
        let dst = dest.join(entry.file_name());
        let meta = src.symlink_metadata().map_err(io_error)?;
        if meta.dev() != dev || (!meta.is_file() && !meta.is_dir()) {
            return Err(AppError::new(format!(
                "Migration stopped at a nested mount, link or special file: {}",
                src.display()
            )));
        }
        if meta.is_dir() {
            if dst.file_name() == Some("lost+found".as_ref())
                && dst.is_dir()
                && fs::read_dir(&src).map_err(io_error)?.next().is_none()
            {
                continue;
            }
            fs::create_dir(&dst).map_err(io_error)?;
            files += copy_tree(&src, &dst)?;
        } else {
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&dst)
                .map_err(io_error)?;
            std::io::copy(&mut read_file(&src)?, &mut file).map_err(io_error)?;
            file.sync_all().map_err(io_error)?;
            drop(file);
            verify(&src, &dst)?;
            files += 1;
        }
    }
    Ok(files)
}

impl Request {
    fn storage_part(&self, source: bool) -> Self {
        let mut part = self.clone();
        part.action = if source { Mount } else { Create };
        part.paths = vec![self.paths[usize::from(!source)].clone()];
        part.options.clear();
        for (name, key) in if source {
            [("method", "source-method"), ("key-file", "key-file")]
        } else {
            [("method", "method"), ("key-file", "new-key-file")]
        } {
            if let Some(value) = self.value(key) {
                part.options.insert(name.into(), vec![value.to_owned()]);
            }
        }
        if !source {
            for key in ["size", "cipher", "filesystem"] {
                if let Some(value) = self.value(key) {
                    part.options.insert(key.into(), vec![value.to_owned()]);
                }
            }
        }
        part
    }
    pub fn migrate(
        &self,
        secrets: &Secrets,
        mut run: impl FnMut(CommandAction) -> AppResult<()>,
    ) -> AppResult<String> {
        if self.action != MigrateEncryption {
            return Err(AppError::new("Expected migrateEncryption."));
        }
        let src = self.storage_part(true);
        let mut dst = self.storage_part(false);
        let dest = &dst.paths[0];
        let source = src.paths[0].canonicalize().map_err(io_error)?;
        if dest.symlink_metadata().is_ok()
            || std::path::absolute(dest)
                .map_err(io_error)?
                .parent()
                .ok_or_else(|| AppError::new("Invalid destination."))?
                .canonicalize()
                .map_err(io_error)?
                .starts_with(&source)
        {
            return Err(AppError::new(
                "Select a new destination outside the source.",
            ));
        }
        if src
            .method()
            .is_some_and(|m| super::volume_type(m).is_none())
        {
            return Err(AppError::new("Select a storage source method."));
        }
        let old = Secrets {
            new: None,
            current: if src.has("key-file") {
                None
            } else {
                Some(secrets.password(false)?)
            },
            ..Default::default()
        };
        let mut new = Secrets {
            current: None,
            new: if dst.has("key-file") {
                None
            } else {
                Some(secrets.password(true)?)
            },
            ..Default::default()
        };
        // Validate creation before acquiring the first view.
        dst.route(&new)?;
        let count = mounted(&src, &old, &mut run, |from, run| {
            operation(&dst, &new, run)?;
            dst.options.retain(|k, _| k == "method" || k == "key-file");
            let unlock = Secrets {
                current: new.new.take(),
                new: None,
                ..Default::default()
            };
            mounted(&dst, &unlock, run, |to, _| copy_tree(from, to))
        })?;
        Ok(format!(
            "Verified {count} files and closed both views. Original retained."
        ))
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
        "apfs" => "diskutil",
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
                .or_else(|_| crate::userspace::readiness(super::volume_type(method).unwrap(), false))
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
    let dir = tempfile::tempdir().map_err(io_error)?;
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
    pub fn methods(
        &self,
        mut run: impl FnMut(CommandAction) -> AppResult<()>,
    ) -> AppResult<String> {
        let mut rows = Vec::new();
        for method in MethodList
            .spec()
            .methods
            .split_whitespace()
            .filter(|m| self.method().is_none_or(|chosen| chosen == *m))
        {
            let ready = availability(method);
            let result = if self.action == MethodBenchmark {
                if self.method().is_none() && ready.is_err() {
                    continue;
                }
                let result = ready
                    .map_err(AppError::new)
                    .and_then(|_| bench(method, &mut run));
                match result {
                    Ok(data) => data,
                    Err(e) if self.method().is_some() => return Err(e),
                    Err(e) => json!({"method":method,"error":e.message}),
                }
            } else {
                let actions = ACTIONS
                    .iter()
                    .filter(|spec| spec.supports(method))
                    .map(|spec| spec.name)
                    .collect::<Vec<_>>();
                let credentials = match method {
                    "age" => "passphrase, identity or hybrid recipient",
                    "gnupg" => "passphrase, passphrase file or keyring",
                    "openssl" => "password, key file or X.509",
                    "luks1" | "luks2" | "pefs" | "geli" | "veracrypt" => "password or key file",
                    _ => "password",
                };
                let mut row = json!({"method":method,"available":ready.is_ok(),"reason":ready.err(),"requires":tool(method),"credentials":credentials,"actions":actions});
                if self.has("json") {
                    if let Some(kind) = super::volume_type(method).filter(|k| crate::vault_modes::eligible(std::env::consts::OS,*k)) {
                        for spec in ACTIONS.iter().filter(|s| s.accepts("mode") && s.supports(method)) {
                            for mode in [crate::PrivilegeMode::Privileged, crate::PrivilegeMode::Unprivileged] {
                                let plan = crate::vault_modes::choice(spec.action,kind,mode,None);
                                row["vault_modes"][spec.name][mode.as_str()] = json!(plan);
                            }
                        }
                    }
                }
                row
            };
            rows.push(result);
        }
        if self.has("json") {
            Ok(Value::Array(rows).to_string())
        } else {
            Ok(rows
                .iter()
                .map(|v| {
                    if self.action == MethodList {
                        format!(
                            "{:<14} {}  {}\n  {}",
                            v["method"].as_str().unwrap_or_default(),
                            v["reason"].as_str().unwrap_or("available"),
                            v["credentials"].as_str().unwrap_or_default(),
                            v["actions"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .filter_map(|a| a.as_str())
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    } else {
                        v.to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join("\n"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn copy_verifies_bytes_and_refuses_symlinks() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        fs::create_dir(a.path().join("nested")).unwrap();
        fs::write(a.path().join("nested/data"), b"verified").unwrap();
        assert_eq!(copy_tree(a.path(), b.path()).unwrap(), 1);
        fs::write(b.path().join("nested/data"), b"altered").unwrap();
        assert!(verify(&a.path().join("nested/data"), &b.path().join("nested/data")).is_err());
        let c = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(a.path(), c.path().join("link")).unwrap();
        assert!(copy_tree(c.path(), b.path()).is_err());
    }
}
