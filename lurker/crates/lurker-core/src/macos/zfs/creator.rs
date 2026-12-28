//! Only new pools require the separately signed macOS OpenZFS creator.
//! A journal is never authority to pick a program or an arbitrary pool.
use super::*;
use std::os::fd::AsRawFd;

const PROGRAM: &str = "/Library/Lurker/OpenZFS/zpool-create";
const RECEIPT: &str = "/Library/Lurker/OpenZFS/release.json";
const SOURCE: &str = "9e634ba87112897cccf920805221cfe4b36119bb125329b672039a3c5a141a05";
const CAPABILITY: &[u8] = b"lurker-zpool-create-v2 zfs-2.4.1-p3\n";
const VERSIONS: &[u8] = b"zfs-2.4.1-p3\nzfs-kmod-2.4.1-p3\n";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    source: String,
    sha256: String,
    team: String,
}

fn unavailable() -> AppError {
    AppError::new(
        "Creating ZFS requires the signed Lurker OpenZFS creator and matching OpenZFSonOsX 2.4.1-p3 tools and driver.",
    )
}

fn signature_requirement(receipt: &[u8], executable: &[u8]) -> AppResult<OsString> {
    let receipt: Receipt = serde_json::from_slice(receipt).map_err(|_| unavailable())?;
    if receipt.source != SOURCE
        || receipt.sha256 != crate::sha256::hex_digest(executable)
        || receipt.team.len() != 10
        || !receipt
            .team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Err(unavailable());
    }
    Ok(format!(
        r#"-R=identifier "org.lurker.openzfs.create" and anchor apple generic and certificate leaf[subject.OU] = "{}" and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"#,
        receipt.team
    ).into())
}

fn inspect(program: &Path, arguments: &[OsString]) -> AppResult<Vec<u8>> {
    let mut cmd = Command::new(crate::trusted_privileged_executable(program)?);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .args(arguments);
    let output = process::output(&mut cmd, Duration::from_secs(15))?;
    if !output.status.success() {
        return Err(unavailable());
    }
    Ok(output.stdout)
}

pub(super) fn check() -> AppResult<()> {
    let program = Path::new(PROGRAM);
    if crate::trusted_privileged_executable(program).map_err(|_| unavailable())? != program {
        return Err(unavailable());
    }
    let metadata = std::fs::symlink_metadata(program).map_err(|_| unavailable())?;
    if metadata.nlink() != 1 || metadata.mode() & 0o6000 != 0 {
        return Err(unavailable());
    }
    let receipt = crate::trust::trusted_runtime_file(Path::new(RECEIPT), 4096)?;
    let binary = crate::trust::trusted_runtime_file(program, 64 * 1024 * 1024)?;
    let requirement = signature_requirement(&receipt, &binary)?;
    inspect(
        Path::new("/usr/bin/codesign"),
        &[
            "--verify".into(),
            "--strict".into(),
            requirement,
            PROGRAM.into(),
        ],
    )?;
    // The signed utility checks its actual dyld image list and the kernel
    // version. The installed tools used for export and reopen must match too.
    if inspect(program, &args(&["--check"]))? != CAPABILITY
        || inspect(&tool("zpool")?, &args(&["--version"]))? != VERSIONS
    {
        return Err(unavailable());
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
pub(in crate::macos) struct CreateIntent {
    name: String,
    parent: PathBuf,
    creator_dev: u64,
    creator_ino: u64,
}

impl CreateIntent {
    pub(in crate::macos) fn prepare(parent: &Path, image: &Path) -> AppResult<Self> {
        available()?;
        let devices = associated_devices(&super::super::images()?, parent, image)?;
        verify_device_family(parent, &devices)?;
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|e| AppError::io("Generate private ZFS pool identity", e))?;
        let name = format!(
            "lurker_{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        let creator = std::fs::symlink_metadata(PROGRAM).map_err(|_| unavailable())?;
        Ok(Self {
            name,
            parent: parent.to_owned(),
            creator_dev: creator.dev(),
            creator_ino: creator.ino(),
        })
    }

    fn verify(&self, parent: &Path, creator: &File) -> AppResult<()> {
        let metadata = creator.metadata().map_err(|_| unavailable())?;
        if self.parent != parent
            || self.creator_dev != metadata.dev()
            || self.creator_ino != metadata.ino()
            || !self.name.strip_prefix("lurker_").is_some_and(|id| {
                id.len() == 32
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
        {
            return Err(AppError::new(
                "ZFS creation identity changed. Preserving the encrypted device.",
            ));
        }
        Ok(())
    }

    /// The caller has published the intent and revalidated the source inode.
    pub(in crate::macos) fn launch(&self, parent: &Path, image: &Path) -> AppResult<()> {
        check()?;
        self.verify(parent, &File::open(PROGRAM).map_err(|_| unavailable())?)?;
        let devices = associated_devices(&super::super::images()?, parent, image)?;
        verify_device_family(parent, &devices)?;
        let sudo = crate::trusted_privileged_executable(Path::new("/usr/bin/sudo"))?;
        let tty = std::io::stdin().is_terminal() || std::io::stderr().is_terminal();
        let program = Path::new(PROGRAM);
        let disk = std::fs::symlink_metadata(parent)
            .map_err(|e| AppError::io("Recheck the authenticated virtual disk", e))?;
        let identity = format!("{}:{}:{}", disk.dev(), disk.ino(), disk.rdev());
        let arguments = [
            "--image".into(),
            self.name.clone().into(),
            parent.into(),
            identity.into(),
        ];
        let mut command = authorized_command(&sudo, program, &arguments, tty);
        // A private empty pipe signals owner death to the privileged supervisor.
        command.stdin(Stdio::piped());
        let result = process::output(&mut command, Duration::from_secs(75))?;
        if !result.status.success() {
            return Err(command_error(program, &result));
        }
        Ok(())
    }

    pub(in crate::macos) fn resolve(
        &self,
        parent: &Path,
        image: &Path,
    ) -> AppResult<(PathBuf, PoolIdentity)> {
        let program = Path::new(PROGRAM);
        if crate::trusted_privileged_executable(program)? != program {
            return Err(unavailable());
        }
        let creator = File::open(program).map_err(|_| unavailable())?;
        self.verify(parent, &creator)?;
        // SAFETY: keep this exact executable open and shared-locked during
        // discovery. A still-running creator holds the exclusive lock.
        if unsafe { libc::flock(creator.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Err(AppError::new(
                "ZFS creation has not released its lock. Retaining the device.",
            ));
        }
        self.match_labels(resolve_device(parent, image)?)
    }

    fn match_labels(
        &self,
        labels: Option<(PathBuf, PoolIdentity)>,
    ) -> AppResult<(PathBuf, PoolIdentity)> {
        labels.filter(|(_, pool)| pool.name == self.name).ok_or_else(|| {
            AppError::new("No unique ZFS labels match the recorded create intent. Preserving the encrypted device.")
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_pins_source_binary_and_signing_team() {
        let mut receipt = serde_json::json!({
            "team": "TEAM123456", "sha256": crate::sha256::hex_digest(b"creator"), "source": SOURCE
        });
        let check = |value: &serde_json::Value, binary: &[u8]| {
            signature_requirement(&serde_json::to_vec(value).unwrap(), binary)
        };
        assert!(check(&receipt, b"creator").is_ok());
        assert!(check(&receipt, b"other").is_err());
        receipt["team"] = "X\" or true".into();
        assert!(check(&receipt, b"creator").is_err());
        receipt["team"] = "TEAM123456".into();
        receipt["source"] = "other".into();
        assert!(check(&receipt, b"creator").is_err());
    }

    #[test]
    fn interrupted_create_requires_the_recorded_parent_binary_and_name() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        let metadata = file.metadata().unwrap();
        let mut intent = CreateIntent {
            name: format!("lurker_{}", "a".repeat(32)),
            parent: "/dev/disk4".into(),
            creator_dev: metadata.dev(),
            creator_ino: metadata.ino(),
        };
        intent.verify(&intent.parent, &file).unwrap();
        assert!(intent.verify(Path::new("/dev/disk40"), &file).is_err());
        intent.creator_ino += 1;
        assert!(intent.verify(&intent.parent, &file).is_err());
        let pool = PoolIdentity {
            name: intent.name.clone(),
            guid: "1".into(),
            vdev_guid: "2".into(),
        };
        let labels = Some((PathBuf::from("/dev/disk4s1"), pool));
        assert!(intent.match_labels(labels.clone()).is_ok());
        assert!(intent.match_labels(None).is_err());
        intent.name = format!("lurker_{}", "b".repeat(32));
        assert!(intent.match_labels(labels).is_err());
    }
}
