//! OpenSSL CMS file operations. Encryption and shared-credential decryption
//! use libcrypto. Private-key decryption uses the matching OpenSSL CLI.

mod library;

use super::{FileOperation, FileRequest};
use crate::{AppError, AppResult};
use std::env;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub(super) fn run(request: &FileRequest, staged: &Path) -> AppResult<()> {
    // Prefer a KEM-capable reader for existing envelopes, including older
    // Lurker files, without imposing that requirement on new certificates.
    let openssl = Openssl::find(request.private_key.is_some())?;
    if request.operation == FileOperation::Encrypt
        || request.passphrase.is_some()
        || request.key_file.is_some()
    {
        return library::run(&openssl, request, staged);
    }

    let mut command = Command::new(&openssl.executable);
    command
        .args(["cms", "-binary"])
        .arg("-in")
        .arg(&request.input);
    command.arg("-out").arg(staged);
    command.args(["-decrypt", "-inform", "DER"]);
    let key = request.private_key.as_ref().ok_or_else(|| {
        AppError::new("OpenSSL CMS decryption needs a private key, AES keyfile, or passphrase.")
    })?;
    command.arg("-inkey").arg(key);
    if let Some(certificate) = &request.certificate {
        command.arg("-recip").arg(certificate);
    }
    // OpenSSL prompts on its terminal only if the private key needs a
    // passphrase. Do not put that passphrase in the command arguments.
    command.stdin(Stdio::inherit());
    let status = command
        .stdout(Stdio::null())
        .status()
        .map_err(|error| AppError::io("Run OpenSSL CMS", error))?;
    if status.success() {
        Ok(())
    } else {
        Err(AppError::new(format!("OpenSSL CMS failed ({status}).")))
    }
}

pub(super) fn command() -> AppResult<std::process::Command> {
    Ok(std::process::Command::new(Openssl::find(false)?.executable))
}

#[derive(Clone, PartialEq)]
struct Openssl {
    executable: PathBuf,
    version: String,
}

impl Openssl {
    fn find(prefer_kem: bool) -> AppResult<Self> {
        let path = env::var_os("PATH").unwrap_or_default();
        let candidates = env::split_paths(&path)
            .filter(|directory| directory.is_absolute())
            .map(|directory| directory.join("openssl"))
            .chain(std::iter::once_with(packaged_commands).flatten());
        let mut fallback = None;
        for candidate in candidates {
            let Some(executable) = backend_path(&candidate) else {
                continue;
            };
            let Ok(probe) = Command::new(&executable)
                .arg("version")
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
            else {
                continue;
            };
            if probe.status.success() {
                if let Some(version) = openssl_version(&String::from_utf8_lossy(&probe.stdout)) {
                    let openssl = Self {
                        executable,
                        version,
                    };
                    if !prefer_kem || cms_kem_version(&openssl.version) {
                        return Ok(openssl);
                    }
                    fallback.get_or_insert(openssl);
                }
            }
        }
        fallback.ok_or_else(|| {
            AppError::new(
                "OpenSSL 3 or newer is required for CMS. Install OpenSSL or add its executable to PATH."
            )
        })
    }

    fn library_candidates(&self) -> impl Iterator<Item = PathBuf> {
        let mut directories = Vec::new();
        if let Ok(result) = Command::new(&self.executable)
            .args(["info", "-modulesdir"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if result.status.success() {
                let modules = PathBuf::from(String::from_utf8_lossy(&result.stdout).trim());
                if modules.is_absolute() {
                    directories.extend(modules.ancestors().skip(1).take(2).map(Path::to_path_buf));
                }
            }
        }
        if let Some(prefix) = self.executable.ancestors().nth(2) {
            directories.extend([prefix.join("lib"), prefix.join("lib64")]);
            // Some base systems split their libraries between /usr and /.
            if prefix == Path::new("/usr") {
                directories.push(PathBuf::from("/lib"));
            }
        }

        directories.into_iter().flat_map(|directory| {
            let mut paths: Vec<_> = fs::read_dir(directory)
                .into_iter()
                .flatten()
                .flatten()
                .filter(|entry| libcrypto_filename(&entry.file_name().to_string_lossy()))
                .map(|entry| entry.path())
                .collect();
            paths.sort_unstable();
            paths
        })
    }
}

fn packaged_commands() -> Vec<PathBuf> {
    let local = Path::new("/usr/local/bin");
    let mut paths = vec![local.join("eopenssl")];
    paths.extend(versioned_entries(local, "eopenssl"));
    for directory in ["/opt/homebrew/opt", "/usr/local/opt"].map(Path::new) {
        paths.push(directory.join("openssl/bin/openssl"));
        paths.extend(versioned_entries(directory, "openssl@").map(|path| path.join("bin/openssl")));
    }
    paths.extend([
        local.join("openssl"),
        "/usr/pkg/bin/openssl".into(),
        "/usr/bin/openssl".into(),
    ]);
    paths
}

// Prefer the package manager's alias, then its newest numbered installation.
fn versioned_entries(directory: &Path, prefix: &str) -> impl Iterator<Item = PathBuf> {
    let mut entries = Vec::new();
    for entry in fs::read_dir(directory).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(version) = name.to_str().and_then(|name| name.strip_prefix(prefix)) else {
            continue;
        };
        if version.split('.').all(version_component) {
            if let Ok(numbers) = version
                .split('.')
                .map(str::parse::<u32>)
                .collect::<Result<Vec<_>, _>>()
            {
                entries.push((numbers, entry.path()));
            }
        }
    }
    entries.sort_unstable();
    entries.into_iter().rev().map(|(_, path)| path)
}

fn cms_kem_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let major = parts.next().and_then(|part| part.parse::<u32>().ok());
    let minor = parts.next().and_then(|part| part.parse::<u32>().ok());
    matches!((major, minor), (Some(3), Some(6..)) | (Some(4..), _))
}

fn openssl_version(description: &str) -> Option<String> {
    let mut fields = description.split_whitespace();
    if fields.next()? != "OpenSSL" {
        return None;
    }
    let version = fields.next()?;
    let major = version.split('.').next()?.parse::<u32>().ok()?;
    (major >= 3).then(|| version.to_owned())
}

fn libcrypto_filename(name: &str) -> bool {
    if name == "libcrypto.dylib" {
        true
    } else if let Some(suffix) = name.strip_prefix("libcrypto.so") {
        suffix.is_empty()
            || (suffix.starts_with('.') && suffix[1..].split('.').all(version_component))
    } else if let Some(version) = name
        .strip_prefix("libcrypto.")
        .and_then(|suffix| suffix.strip_suffix(".dylib"))
    {
        version.split('.').all(version_component)
    } else {
        false
    }
}

fn version_component(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
}

fn backend_path(path: &Path) -> Option<PathBuf> {
    let canonical = path.canonicalize().ok()?;
    if !canonical.is_file() {
        return None;
    }
    // A normal invocation may use Homebrew and its own PATH. If invoked as
    // root, never execute or dlopen something another user can replace.
    if unsafe { libc::geteuid() } == 0
        && !canonical.ancestors().all(|ancestor| {
            fs::symlink_metadata(ancestor).is_ok_and(|metadata| {
                !metadata.is_symlink() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
            })
        })
    {
        return None;
    }
    Some(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbered_packages_follow_native_names_and_numeric_order() {
        let root = crate::temporary_fixture().unwrap();
        let directory = root.path();
        for name in [
            "openssl@9",
            "openssl@10",
            "openssl@9.1",
            "openssl@latest",
            "eopenssl",
            "eopenssl99",
            "eopenssl99.old",
            "eopenssl+1",
        ] {
            fs::write(directory.join(name), []).unwrap();
        }
        assert_eq!(
            versioned_entries(directory, "openssl@").collect::<Vec<_>>(),
            ["openssl@10", "openssl@9.1", "openssl@9"].map(|name| directory.join(name))
        );
        assert_eq!(
            versioned_entries(directory, "eopenssl").collect::<Vec<_>>(),
            [directory.join("eopenssl99")]
        );
    }

    #[test]
    fn separate_installation_uses_its_own_libraries() {
        let root = crate::temporary_fixture().unwrap();
        let lib = root.path().join("lib");
        fs::create_dir(&lib).unwrap();
        for name in ["libcrypto.dylib", "libcrypto.so.99", "libcrypto.so.old"] {
            fs::write(lib.join(name), []).unwrap();
        }
        let provider = Openssl {
            executable: root.path().join("bin/openssl"),
            version: "99".into(),
        };
        assert_eq!(
            provider.library_candidates().collect::<Vec<_>>(),
            [lib.join("libcrypto.dylib"), lib.join("libcrypto.so.99")]
        );
    }
}
