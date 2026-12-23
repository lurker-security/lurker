//! Apple Encryption on native APFS data volumes.
use super::*;
use std::os::unix::fs::FileTypeExt;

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
#[derive(Deserialize, PartialEq)]
struct DiskInfo {
    #[serde(rename = "DeviceIdentifier")]
    device: String,
    #[serde(rename = "WholeDisk")]
    whole: bool,
    #[serde(rename = "ParentWholeDisk")]
    parent: String,
    #[serde(rename = "VirtualOrPhysical")]
    location: Option<String>,
    #[serde(rename = "PartitionMapPartition", default)]
    partition: bool,
    #[serde(rename = "Content", default)]
    content: String,
    #[serde(rename = "WritableMedia")]
    writable: bool,
    #[serde(rename = "OSInternalMedia", default)]
    reserved: bool,
    #[serde(rename = "SystemImage", default)]
    system: bool,
    #[serde(rename = "DeviceTreePath")]
    tree: Option<String>,
    #[serde(rename = "DiskUUID")]
    uuid: Option<String>,
    #[serde(rename = "TotalSize")]
    size: u64,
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
        let invalid =
            || AppError::new("Expected one plain APFS volume on the decrypted VeraCrypt disk.");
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
        && node
            .strip_prefix(parent)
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
    let Some(name) = source.to_str().and_then(|s| s.strip_prefix("/dev/")) else {
        return Ok(None);
    };
    let mut selected = None;
    for container in containers {
        let store = container
            .stores
            .iter()
            .any(|s| s.device == name || whole_disk_slice(&s.device, name));
        for v in &container.volumes {
            if v.encrypted && v.roles.is_empty() && (store || v.device == name) {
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
    let selected = creation_target(&c.target)?;
    let mut pass = secret(c.passphrase.as_deref(), true)?;
    pass.push(b'\n');
    if creation_target(&c.target)? != selected {
        return Err(AppError::new(
            "Selected device changed. Check the target and try again.",
        ));
    }
    let store = if selected.whole {
        let store = partition_disk(&selected.device)?;
        let partition = creation_target(&device(&store))?;
        if partition.parent != selected.device || info(&c.target)?.tree != selected.tree {
            return Err(AppError::new(
                "The selected disk changed during partitioning.",
            ));
        }
        store
    } else {
        selected.device
    };
    initialize_partition(&store, &pass)?;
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
#[derive(Deserialize)]
struct DiskList {
    #[serde(rename = "AllDisksAndPartitions")]
    disks: Vec<DiskEntry>,
}

#[derive(Deserialize)]
struct DiskEntry {
    #[serde(rename = "DeviceIdentifier")]
    device: String,
    #[serde(rename = "Content", default)]
    content: String,
    #[serde(rename = "MountPoint")]
    mountpoint: Option<PathBuf>,
    #[serde(rename = "Partitions", default)]
    partitions: Vec<DiskEntry>,
}

fn partitions(parent: &str) -> AppResult<Vec<DiskEntry>> {
    let mut list: DiskList = decode(&disk(&args(&["list", "-plist", parent]), None)?.stdout)?;
    if list.disks.len() != 1
        || list.disks[0].device != parent
        || list.disks[0]
            .partitions
            .iter()
            .any(|p| !whole_disk_slice(&p.device, parent))
    {
        return Err(AppError::new(
            "Cannot identify the selected disk's partitions.",
        ));
    }
    Ok(list.disks.remove(0).partitions)
}

fn safe_parent(inventory: &[Container], root: &str, parent: &str) -> bool {
    // Refuse every physical store of the startup container, including Fusion drives.
    inventory
        .iter()
        .any(|c| c.reference == root && !c.stores.is_empty())
        && !inventory.iter().any(|c| {
            c.stores
                .iter()
                .any(|s| s.device == parent || whole_disk_slice(&s.device, parent))
        })
}

fn creation_target(target: &Path) -> AppResult<DiskInfo> {
    let refuse = || {
        AppError::new("Select an unmounted non-system data disk or partition without an existing APFS container.")
    };
    if !fs::symlink_metadata(target).is_ok_and(|m| m.file_type().is_block_device()) {
        return Err(refuse());
    }
    let d = info(target)?;
    if target != device(&d.device)
        || d.system
        || d.reserved
        || !d.writable
        || d.mountpoint
            .as_ref()
            .is_some_and(|p| !p.as_os_str().is_empty())
    {
        return Err(refuse());
    }
    let root: plist::Value = decode(&disk(&args(&["info", "-plist", "/"]), None)?.stdout)?;
    let reference = root
        .as_dictionary()
        .and_then(|d| d.get("APFSContainerReference"))
        .and_then(|v| v.as_string())
        .ok_or_else(refuse)?;
    if !safe_parent(&containers()?, reference, &d.parent) {
        return Err(refuse());
    }
    if d.whole {
        if d.parent != d.device
            || d.tree.as_deref().is_none_or(str::is_empty)
            || d.location.as_deref() != Some("Physical")
            || partitions(&d.device)?.iter().any(|p| {
                p.mountpoint
                    .as_ref()
                    .is_some_and(|p| !p.as_os_str().is_empty())
                    || !matches!(
                        p.content.as_str(),
                        "EFI"
                            | "Microsoft Basic Data"
                            | "Apple_HFS"
                            | "Linux Filesystem"
                            | "DOS_FAT_32"
                    )
            })
        {
            return Err(refuse());
        }
    } else {
        if !d.partition
            || !whole_disk_slice(&d.device, &d.parent)
            || !matches!(
                d.content.as_str(),
                "Microsoft Basic Data" | "Apple_HFS" | "Linux Filesystem"
            )
        {
            return Err(refuse());
        }
        let parent = info(&device(&d.parent))?;
        if !parent.whole || parent.system || parent.reserved || !parent.writable {
            return Err(refuse());
        }
        if parent.location.as_deref() != Some("Physical") {
            // Only a login-user-owned, plain disk image can act as a test partition.
            veracrypt_device::identity(target)?;
        }
    }
    Ok(d)
}

fn partition_disk(parent: &str) -> AppResult<String> {
    disk(
        // Request a data partition without a filesystem. An APFS partition type
        // would already claim the store before createContainer can initialize it.
        &args(&["partitionDisk", parent, "GPT", "ExFAT", "%noformat%", "R"]),
        None,
    )?;
    let mut stores = partitions(parent)?
        .into_iter()
        .filter(|p| p.content == "Microsoft Basic Data");
    stores
        .next()
        .filter(|_| stores.next().is_none())
        .map(|p| p.device)
        .ok_or_else(|| AppError::new("New data partition was not found."))
}

fn initialize_partition(store: &str, pass: &[u8]) -> AppResult<()> {
    disk(&args(&["apfs", "createContainer", store]), None)?;
    let container = containers()?
        .into_iter()
        .find(|c| c.stores.iter().any(|s| s.device == store))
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
    let mountpoint = if c.open_only {
        PathBuf::new()
    } else {
        target_path(&c.mountpoint)?
    };
    if !c.open_only
        && mountpoint.exists()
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
    if force && volume.mountpoint.is_some() {
        // macOS also locks an encrypted APFS volume when unmounting it.
        disk(
            &[
                "unmount".into(),
                "force".into(),
                volume.source.clone().into(),
            ],
            None,
        )?;
    } else {
        disk(
            &[
                "apfs".into(),
                "lockVolume".into(),
                volume.source.clone().into(),
            ],
            None,
        )?;
    }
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
            stores: vec![Store {
                device: "disk42".into(),
            }],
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
        assert_eq!(
            select_inner_volume(&containers, Path::new("/dev/disk4")).unwrap(),
            None
        );
        containers[0].volumes[0].encrypted = true;
        assert!(select_inner_volume(&containers, store).is_err());
        containers[0].volumes[0].encrypted = false;
        containers[0].volumes[0].device = "disk430s1".into();
        assert!(select_inner_volume(&containers, store).is_err());
        containers[0].volumes[0].device = "disk43s1".into();
        containers[0].stores.push(Store {
            device: "disk55".into(),
        });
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
        assert_eq!(find(&containers, "/dev/disk42"), Some(device("disk43s1")));
        assert_eq!(find(&containers, "/dev/disk4"), None);
        assert!(!safe_parent(&containers, "disk43", "disk42"));
        assert!(!safe_parent(&containers, "unknown", "disk4"));
        assert!(safe_parent(&containers, "disk43", "disk4"));
        containers[0].volumes.push(ApfsVolume {
            device: "disk43s2".into(),
            uuid: "other".into(),
            encrypted: true,
            locked: true,
            roles: vec![],
        });
        assert!(encrypted_volume(&containers, Path::new("/dev/disk42")).is_err());
        assert_eq!(find(&containers, "/dev/disk43s2"), Some(device("disk43s2")));
        containers[0].volumes.pop();
        containers[0].volumes[0].encrypted = false;
        assert_eq!(find(&containers, "/dev/disk42s2"), None);
        containers[0].volumes[0].encrypted = true;
        containers[0].volumes[0].roles.push("System".into());
        assert_eq!(find(&containers, "/dev/disk42s2"), None);
    }
}
