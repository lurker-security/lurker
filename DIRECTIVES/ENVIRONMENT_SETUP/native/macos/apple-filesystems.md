# Host tools for Apple encrypted images

- APFS, exFAT and FAT32 use system facilities.
- NTFS uses the host mkntfs formatter and the free TT NTFS Native
  FSKit driver. A writable request that first encounters Apple's read-only
  NTFS mount is closed normally and remounted through the identified native
  FSKit route. A silent read-only downgrade is refused.
- OpenZFS uses the separately installed native OpenZFSonOsX driver and trusted
  administrator-owned ZFS utilities. Existing single-device pool/sole-vdev GUID
  checks, private mounts and normal pool export apply to Apple images too.

## Creating OpenZFS pools

New ZFS filesystems in both Apple and VeraCrypt images require the signed
[Lurker OpenZFS creator package](../../../BUILD_AND_PACKAGING/packaging/macos-backends.md#separate-openzfs-creator-package)
and matching OpenZFSonOsX 2.4.1-p3 tools and loaded driver. An administrator
installs the package under `/Library/Lurker/OpenZFS`. Keep that real directory,
its ancestors, `release.json` and `zpool-create` root-owned and protected
from group and other writes. The creator has no setuid bit. Lurker verifies
the receipt, signature, runtime libraries and version before requesting
authorization. Failed checks block creation. Existing pools still use the
installed native tools for discovery, import, mount, close and export.

Before creation Lurker records the random pool name, authenticated image,
whole virtual disk and creator identity. After authorization the creator
rechecks the device node identity. It stops its own process group after
60 seconds or on loss of the login process. Lurker bounds the outer create
wait at 75 seconds. The suite's plain-file creator has a 20-second limit. A failed command can
leave a real pool. Recovery requires the original creator to release its
lock, then checks the exact attachment and unique labels against the intended
name. Lurker saves both GUIDs before export. Ambiguous or missing proof
keeps the encrypted device and session for inspection. Never export by name
alone or replace the creator during recovery.
