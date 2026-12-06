# Host tools for Apple encrypted images

- ext4 uses the host e2fsprogs formatter and fuse-ext2 with the local FUSE-T
  FSKit transport. Its new filesystem root belongs to the invoking login user.
- NTFS uses the host mkntfs formatter and the permanently free TT NTFS Native
  FSKit driver. A writable request that first encounters Apple's read-only
  NTFS mount is closed normally and remounted through the identified native
  FSKit route. A silent read-only downgrade is refused.
- OpenZFS uses the separately installed native OpenZFSonOsX driver and trusted
  administrator-owned ZFS utilities. Existing single-device pool/sole-vdev GUID
  checks, private mounts and normal pool export apply to Apple images too.
