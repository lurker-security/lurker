# NetBSD native FUSE access prerequisite

The current NetBSD resolver checks the libraries in `/usr/lib`. The pinned
NetBSD 11 source and correction were natively qualified on NetBSD 11.1 amd64.
The installation below describes that lab setup. Stable packages must leave
base libraries intact. Use a compatible OS provider or a [private provider](../../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md)
once the resolver and all affected consumers support it.

`lurker/native/netbsd/fuse-access.patch` corrects the userland access boundary without changing the
kernel, cache flags, flush behavior or encryption profiles. It accepts native and
legacy basic access bits, keeps libperfuse attributes current, and applies FUSE
mounting-user admission across credential-bearing ReFUSE operations. Standard
`allow_other`, `allow_root` and opt-in `default_permissions` are handled explicitly.
The default-permission path checks parent search/write access during lookup,
including creation, deletion and rename. The writable ext4 adapter requests this
native option explicitly; filesystem access callbacks alone do not enforce it.
The original upstream notices remain in the source and build output.

Upstream source:
https://github.com/NetBSD/src/tree/4299530ca04c23eff6e740a3d97d29bca16c22fe/lib

Build as the ordinary user on the target NetBSD host, using a new private work
directory. The script pins all 90 source files, verifies the installed public
puffs ABI header, applies the exact reviewed patch, builds with the native C
compiler and verifies the capability functions in a separate native process.

```sh
mkdir -m 700 /path/to/netbsd-fuse-work
python3 tools/environment/scripts/build-netbsd-fuse-prerequisite.py \
  --cache /path/to/netbsd-fuse-work/cache \
  --output /path/to/netbsd-fuse-work/output
```

The output contains `libpuffs.so.2`, `libperfuse.so.0`, `librefuse.so.2`, a manifest,
the build log, the applied patch and the exact source tree with its notices.
The builder does not modify the host installation. Do not run a user-writable
builder or library as an elevated Lurker backend.

The existing lab installation procedure is retained for reference only.

1. Close every FUSE/PUFFS mount normally and verify its daemons have exited.
2. Preserve the current native library files, symlinks, permissions and SHA-256
   hashes in a root-private backup. Resolve the actual versioned targets behind
   `/usr/lib/libpuffs.so.2`, `/usr/lib/libperfuse.so.0` and
   `/usr/lib/librefuse.so.2`; do not guess a different installed version.
3. Copy the reviewed output into an administrator-owned staging directory and
   verify its manifest and library hashes there. Install each matching library
   atomically at its native versioned target, preserving root ownership and the
   original read-only library permissions. Do not change unrelated libraries.
4. In a fresh process verify `puffs_access_abi_version` and
   `perfuse_access_cache_version` return `1`, and
   `refuse_access_policy_version` returns `2`. Verify actual loaded native paths, rather than
   only executable arguments or predicted dependency paths.
5. Recheck caller access and unrelated-user denial using a traversable test
   parent: the caller must list/read/write, sync, append, close and reopen; an
   unrelated UID must be denied listing, reading and writing. A nonzero command
   exit after printing private data is not a privacy pass.

Restore the backed-up native libraries if those checks fail. Later OS updates
may replace these libraries, so Lurker checks the native capability versions
before starting affected filesystem operations.

Ordinary-user CryFS additionally needs administrator-enabled
`vfs.generic.usermount=1` and read/write group access to the native puffs device.
Use a narrowly scoped group rather than world-writable device permissions.
Lurker does not silently change either prerequisite. These access corrections do
not add shared-memory mapping to ReFUSE; the separately recorded SQLite WAL
limitation remains.

## CGD with NTFS

Install the pkgsrc NTFS tools. Verify that `/usr/pkg/bin/ntfs-3g` and
`/usr/pkg/sbin/mkntfs` are available. The libperfuse socket queues for this
filesystem need a `kern.sbmax` value of at least `4194304` bytes.

Setup checks the live limit and the value in `/etc/sysctl.conf`. Apply raises
low limits and keeps larger settings. Use `/sbin/sysctl -n kern.sbmax` to
check the live value before running the NTFS cases.

## ZFS shutdown hook for N06

Install this hook on the assigned disposable NetBSD guest. Use the native CGD and ZFS modules and the base system `zpool` and `zfs` commands. In the site file, set `hosts.netbsd.allow_reboot = true`. Make sure that normal shutdown runs the scripts in `/etc/rc.d` and that SSH starts again after reboot.

From the suite checkout on that guest, use the Python from the development environment. Use the same suite revision that the coordinator uses.

```sh
PYTHONPATH=tools/common/src python -m lurker_lab.environment.netbsd_zfs_shutdown install
PYTHONPATH=tools/common/src python -m lurker_lab.environment.netbsd_zfs_shutdown verify
```

The installer uses `sudo -n`. It creates `/etc/rc.d/lurker_qa_zfs` with owner `root`, group `wheel`, and mode `0555`. If a file is already at this path, the installer requires the same bytes. Verify checks the bytes, ownership, and native shutdown order. Ordinary shutdown without an active N06 request has no pool to export.

## Desktop test prerequisites

Install the native `xbase` set for X11 clients and xauth. On NetBSD 11.1
amd64, Apply fills in missing X headers, Fontconfig configuration and Xvfb
from the pinned `xcomp`, `xetc` and `xserver` release sets. Extraction keeps
existing files. The package profile supplies DejaVu fonts and xdotool.
See https://ftp.netbsd.org/pub/NetBSD/NetBSD-11.1/amd64/INSTALL.html

Apply creates the root-owned `/tmp/.X11-unix` directory with mode `1777`.
Run Apply again after a reboot that clears `/tmp`. Doctor checks both the
directory and X11 prerequisites. Tests start a private authenticated display
as the login user.
