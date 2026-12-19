# Host tools for Apple encrypted images

- APFS, exFAT and FAT32 use system facilities.
- NTFS uses the host mkntfs formatter and the free TT NTFS Native
  FSKit driver. A writable request that first encounters Apple's read-only
  NTFS mount is closed normally and remounted through the identified native
  FSKit route. A silent read-only downgrade is refused.
- OpenZFS uses the separately installed native OpenZFSonOsX driver and trusted
  administrator-owned ZFS utilities. Existing single-device pool/sole-vdev GUID
  checks, private mounts and normal pool export apply to Apple images too.
