# Native macFUSE exFAT backing filesystem

Apple's exFAT FSKit route does not provide the new-file exclusive publication
primitive required by CryFS. The patched macFUSE exFAT driver provides an alternative for directory vaults. The
container's selected filesystem and the directory vault's backing filesystem
remain separate concepts. The current package omits this driver.
If no upstream package supplies the needed behavior, [include the
source, patch and built driver](../../../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions)
in the release. The following steps are for maintainers.

Use the mature GPL-2.0-or-later Free exFAT implementation, v1.4.0, revision
`0372fdeab2b878736fa20c9c510a0766a7996cdc`:
https://github.com/relan/exfat
https://github.com/relan/exfat/releases/tag/v1.4.0

Apply `exfat-macfuse-exclusive.patch`. It implements the macFUSE 2 `renamex`
callback for ordinary rename and Darwin `RENAME_EXCL`. The upstream driver
always invokes `fuse_main` with `-s`, so its destination check and namespace
mutation run on one dispatcher. Unsupported swap flags are refused. This patch
must not be applied to a multithreaded dispatcher without a namespace lock.
The upstream file and directory fsync callback flushes nodes and filesystem
metadata, then invokes `exfat_fsync` on the backing device/file.

Build as the login user with macFUSE's separately installed FUSE 2 SDK. When
FUSE 3 is also installed, use a private pkg-config directory containing only
macFUSE's `fuse.pc`; do not accidentally select FUSE-T or FUSE 3:

```sh
git clone --branch v1.4.0 https://github.com/relan/exfat.git
cd exfat
git rev-parse HEAD
patch -p1 < /absolute/path/to/exfat-macfuse-exclusive.patch
autoreconf --install
mkdir /absolute/private/macfuse2-pc
cp /usr/local/lib/pkgconfig/fuse.pc /absolute/private/macfuse2-pc/
PKG_CONFIG_PATH=/absolute/private/macfuse2-pc \
PKG_CONFIG_LIBDIR=/absolute/private/macfuse2-pc \
  ./configure --prefix=/absolute/private/exfat-stage
make -j1
otool -L fuse/mount.exfat-fuse
```

Verify the linked macFUSE and system libraries. Install the executable using the trusted system `install`
program as `/usr/local/libexec/lurker-filesystems/fuse-exfat-macfuse`, owned by
root:wheel, mode 0755. Include the license with the host prerequisite.
Do not run a user-writable build with sudo. Install macFUSE separately.

For an already identified, disposable, login-user-owned raw filesystem image,
`mkfs/mkexfatfs IMAGE` creates an exFAT filesystem. The tested mount command is:

```sh
/usr/local/libexec/lurker-filesystems/fuse-exfat-macfuse -d \
  -o rw,uid=501,gid=20,umask=077,fmask=177,dmask=077 IMAGE MOUNTPOINT
```

Use the actual login UID/GID. The mount masks provide 0700 directories and 0600
files; they do not demonstrate per-file Unix permission changes on exFAT. Check
the actual local `macfuse` mount and exFAT boot signature before writing. Close
vaults normally before unmounting the backing filesystem and wait for its driver
to exit. Never format a guessed device or replace an existing mounted driver.
