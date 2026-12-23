//! Apple Encryption on native APFS data volumes.
use super::*;

#[derive(Deserialize)]
struct Containers {
    #[serde(rename = "Containers", default)]
    containers: Vec<Container>,
}
#[derive(Deserialize)]
struct Container {
    #[serde(rename = "ContainerReference")]
    reference: String,
    #[serde(rename = "PhysicalStores", default)]
    stores: Vec<Store>,
    #[serde(rename = "Volumes", default)]
    volumes: Vec<ApfsVolume>,
}
#[derive(Deserialize)]
struct Store {
    #[serde(rename = "DeviceIdentifier")]
    device: String,
}
#[derive(Deserialize)]
struct ApfsVolume {
    #[serde(rename = "DeviceIdentifier")]
    device: String,
    #[serde(rename = "APFSVolumeUUID")]
    uuid: String,
    #[serde(rename = "FileVault", default)]
    encrypted: bool,
    #[serde(rename = "Locked", default)]
    locked: bool,
    #[serde(rename = "Roles", default)]
    roles: Vec<String>,
}
#[derive(Deserialize)]
struct DiskInfo {
    #[serde(rename = "DeviceIdentifier")]
    device: String,
    #[serde(rename = "WholeDisk")]
    whole: bool,
    #[serde(rename = "Internal", default)]
    internal: bool,
    #[serde(rename = "MountPoint")]
    mountpoint: Option<PathBuf>,
}
fn disk(arguments: &[OsString], input: Option<&[u8]>) -> AppResult<ProcessOutput> {
    checked(Path::new(DISKUTIL), arguments, input)
}
fn info(path: &Path) -> AppResult<DiskInfo> {
    decode(&disk(&["info".into(), "-plist".into(), path.into()], None)?.stdout)
}
fn containers() -> AppResult<Vec<Container>> {
    Ok(decode::<Containers>(&disk(&args(&["apfs", "list", "-plist"]), None)?.stdout)?.containers)
}
fn device(name: &str) -> PathBuf {
    PathBuf::from(format!("/dev/{name}"))
}

pub(super) fn veracrypt_volume(store: &Path) -> AppResult<Option<PathBuf>> {
    select_inner_volume(&containers()?, store)
}

fn select_inner_volume(containers: &[Container], store: &Path) -> AppResult<Option<PathBuf>> {
    let mut selected = None;
    for container in containers {
        if !container.stores.iter().any(|s| device(&s.device) == store) {
            continue;
        }
        let invalid = || {
            AppError::new("Expected one plain APFS volume on the decrypted VeraCrypt disk.")
        };
        if container.stores.len() != 1 || container.volumes.len() != 1 || selected.is_some() {
            return Err(invalid());
        }
        let volume = &container.volumes[0];
        if volume.encrypted
            || volume.locked
            || !volume.roles.is_empty()
            || !whole_disk_slice(&volume.device, &container.reference)
        {
            return Err(invalid());
        }
        selected = Some(device(&volume.device));
    }
    Ok(selected)
}

fn whole_disk_slice(node: &str, parent: &str) -> bool {
    let decimal = |s: &str| !s.is_empty() && s.bytes().all(|byte| byte.is_ascii_digit());
    parent.strip_prefix("disk").is_some_and(decimal)
        && node.strip_prefix(parent)
            .and_then(|s| s.strip_prefix('s'))
            .is_some_and(decimal)
}

fn image_owns(image: &Image, container: &Container) -> bool {
    container.stores.iter().any(|store| {
        image
            .entities
            .iter()
            .any(|e| e.device == device(&store.device))
    })
}
fn encrypted_volume(containers: &[Container], source: &Path) -> AppResult<Option<PathBuf>> {
    let mut selected = None;
    for container in containers {
        let store = container.stores.iter().any(|s| device(&s.device) == source);
        for v in &container.volumes {
            if v.encrypted && v.roles.is_empty() && (store || device(&v.device) == source) {
                if selected.is_some() {
                    return Err(AppError::new("Select a single encrypted APFS volume."));
                }
                selected = Some(device(&v.device));
            }
        }
    }
    Ok(selected)
}

pub(crate) fn resolve(source: &Path) -> AppResult<Option<PathBuf>> {
    encrypted_volume(&containers()?, source)
}

pub(super) fn list() -> AppResult<Vec<Volume>> {
    let attached = images()?;
    let mut result = Vec::new();
    for container in containers()? {
        let image = attached.iter().find(|i| image_owns(i, &container));
        if image.is_some_and(|i| i.owner.is_some_and(|uid| uid != crate::effective_uid())) {
            continue;
        }
        for v in container
            .volumes
            .iter()
            .filter(|v| v.encrypted && !v.locked && v.roles.is_empty())
        {
            let path = device(&v.device);
            let details = info(&path)?;
            result.push(Volume {
                source: path.clone(),
                devices: vec![path],
                mountpoint: details.mountpoint.filter(|p| !p.as_os_str().is_empty()),
                kind: VolumeType::Apple,
                readonly: image.is_some_and(|i| !i.writable),
                filesystem: Some("apfs".into()),
            });
        }
    }
    Ok(result)
}

pub(super) fn create(c: CreateCommand, output: Output) -> AppResult<()> {
    if c.cipher != CreateCipher::Aes || c.keyfile.is_some() {
        return Err(AppError::new(
            "APFS uses its native encryption profile and accepts a password only.",
        ));
    }
    if !c.force || c.size_gb.is_some() || c.filesystem.is_some() {
        return Err(AppError::new(
            "Apple device creation erases data and requires --force, no size and no filesystem.",
        ));
    }
    let mut pass = secret(c.passphrase.as_deref(), true)?;
    pass.push(b'\n');
    initialize_partition(&c.target, &pass)?;
    output.msg2("Created APFS encrypted volume");
    Ok(())
}
fn add_volume(container: &str, pass: &[u8]) -> AppResult<()> {
    disk(
        &args(&[
            "apfs",
            "addVolume",
            container,
            "APFS",
            "Lurker",
            "-stdinpassphrase",
            "-nomount",
        ]),
        Some(pass),
    )?;
    Ok(())
}
fn initialize_partition(target: &Path, pass: &[u8]) -> AppResult<()> {
    let details = info(target)?;
    if details.whole
        || details.internal
        || details
            .mountpoint
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty())
    {
        return Err(AppError::new("Select an unmounted external data partition. Whole disks and internal disks are refused."));
    }
    // Never initialize an existing APFS container whose other volumes may be mounted.
    if containers()?
        .iter()
        .any(|c| c.stores.iter().any(|s| s.device == details.device))
    {
        return Err(AppError::new(
            "Partition already contains an APFS container.",
        ));
    }
    disk(
        &["apfs".into(), "createContainer".into(), target.into()],
        None,
    )?;
    let container = containers()?
        .into_iter()
        .find(|c| c.stores.iter().any(|s| s.device == details.device))
        .ok_or_else(|| AppError::new("New APFS container was not found."))?;
    add_volume(&container.reference, pass)?;
    let created = containers()?
        .into_iter()
        .find(|c| c.reference == container.reference)
        .and_then(|c| c.volumes.into_iter().find(|v| v.encrypted))
        .ok_or_else(|| AppError::new("New encrypted volume was not found."))?;
    if !created.locked {
        disk(&args(&["apfs", "lockVolume", &created.uuid]), None)?;
    }
    Ok(())
}

pub(super) fn mount(c: MountCommand, output: Output) -> AppResult<()> {
    require_no_tag(c.tag.as_deref())?;
    if c.keyfile.is_some() {
        return Err(AppError::new("APFS accepts a password only."));
    }
    let source = existing(&c.source)?;
    let mountpoint = if c.open_only { PathBuf::new() } else { target_path(&c.mountpoint)? };
    if !c.open_only && mountpoint.exists()
        && (!mountpoint.is_dir()
            || fs::read_dir(&mountpoint)
                .map_err(|e| AppError::io("Inspect mountpoint", e))?
                .next()
                .is_some())
    {
        return Err(AppError::new("Mountpoint must be an empty directory."));
    }
    let mut pass = secret(c.passphrase.as_deref(), false)?;
    pass.push(b'\n');
    let volume = containers()?
        .into_iter()
        .flat_map(|container| container.volumes)
        .find(|v| device(&v.device) == source && v.encrypted && v.roles.is_empty())
        .ok_or_else(|| AppError::new("Select an encrypted APFS data volume."))?;
    if !volume.locked {
        return Err(AppError::new(
            "APFS volume is already unlocked. Close it first.",
        ));
    }
    if !c.open_only && !mountpoint.exists() {
        fs::create_dir(&mountpoint).map_err(|e| AppError::io("Create APFS mountpoint", e))?;
    }
    disk(
        &args(&[
            "apfs",
            "unlockVolume",
            &volume.uuid,
            "-stdinpassphrase",
            "-nomount",
        ]),
        Some(&pass),
    )?;
    if c.open_only {
        output.success("Unlocked APFS volume");
        return Ok(());
    }
    let mut a = args(&["mount"]);
    if c.readonly {
        a.push("readOnly".into());
    }
    a.extend([
        "nobrowse".into(),
        "-mountOptions".into(),
        "nosuid,nodev".into(),
        "-mountPoint".into(),
        mountpoint.clone().into(),
        volume.uuid.clone().into(),
    ]);
    if let Err(error) = disk(&a, None) {
        disk(&args(&["apfs", "lockVolume", &volume.uuid]), None)?;
        return Err(error);
    }
    output.msg2(&format!("Mounted APFS at {}", mountpoint.display()));
    Ok(())
}

pub(super) fn lock(volume: &Volume, force: bool, output: Output) -> AppResult<()> {
    if force {
        if let Some(point) = &volume.mountpoint {
            disk(&["unmount".into(), "force".into(), point.clone().into()], None)?;
        }
    }
    disk(
        &[
            "apfs".into(),
            "lockVolume".into(),
            volume.source.clone().into(),
        ],
        None,
    )?;
    output.msg2("Locked APFS volume");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn veracrypt_inner_apfs_requires_one_plain_volume_on_one_verified_store() {
        let mut containers = vec![Container {
            reference: "disk43".into(),
            stores: vec![Store { device: "disk42".into() }],
            volumes: vec![ApfsVolume {
                device: "disk43s1".into(),
                uuid: "test".into(),
                encrypted: false,
                locked: false,
                roles: vec![],
            }],
        }];
        let store = Path::new("/dev/disk42");
        assert_eq!(
            select_inner_volume(&containers, store).unwrap().as_deref(),
            Some(Path::new("/dev/disk43s1"))
        );
        assert_eq!(select_inner_volume(&containers, Path::new("/dev/disk4")).unwrap(), None);
        containers[0].volumes[0].encrypted = true;
        assert!(select_inner_volume(&containers, store).is_err());
        containers[0].volumes[0].encrypted = false;
        containers[0].volumes[0].device = "disk430s1".into();
        assert!(select_inner_volume(&containers, store).is_err());
        containers[0].volumes[0].device = "disk43s1".into();
        containers[0].stores.push(Store { device: "disk55".into() });
        assert!(select_inner_volume(&containers, store).is_err());
    }
    #[test]
    fn auto_device_probe_requires_a_matching_encrypted_apfs_data_volume() {
        let mut containers = vec![Container {
            reference: "disk43".into(),
            stores: vec![Store {
                device: "disk42s2".into(),
            }],
            volumes: vec![ApfsVolume {
                device: "disk43s1".into(),
                uuid: "test".into(),
                encrypted: true,
                locked: true,
                roles: vec![],
            }],
        }];
        let find = |c: &[Container], path: &str| encrypted_volume(c, Path::new(path)).unwrap();
        let volume = device("disk43s1");
        assert_eq!(find(&containers, "/dev/disk42s2"), Some(volume.clone()));
        assert_eq!(find(&containers, "/dev/disk43s1"), Some(volume));
        assert_eq!(find(&containers, "/dev/disk42s3"), None);
        containers[0].volumes[0].encrypted = false;
        assert_eq!(find(&containers, "/dev/disk42s2"), None);
        containers[0].volumes[0].encrypted = true;
        containers[0].volumes[0].roles.push("System".into());
        assert_eq!(find(&containers, "/dev/disk42s2"), None);
    }
}
