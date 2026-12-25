# NetBSD storage prerequisites

Environment Setup leaves the base libraries in `/usr/lib` intact. The
[NetBSD package](../../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
supplies private puffs, ReFUSE, perfuse and perfused. The installed tests
check the mapped provider files and access-policy versions.

## CryFS

Use the existing device group if only the build login belongs to it.
Otherwise use the login's private primary group. Check primary and
supplementary members. Exclude group zero. If neither group is suitable,
block PUFFS setup. Keep groups and account memberships unchanged.

On the build host, `lurker-env apply` enables `vfs.generic.usermount=1`.
It assigns the private group to `/dev/putter` (mode `0660`) if needed.
Root owns the device and the `/dev/puffs` link. Keep the native link
permissions if the login has read and write access. For a blocked link
or an unmapped link group, use the private group and mode `0770`.

For an installed application, see [NetBSD CryFS access](../../../../docs/usage.md#netbsd-cryfs-access).
Shared writable mappings and SQLite WAL remain unsupported.

## CGD with exFAT

Install `fuse-exfat` for `mkexfatfs`, `exfatfsck` and `mount.exfat-fuse`.
Keep space for a sparse, temporary filesystem template under `/var/tmp`.
It holds only the initial empty filesystem metadata.

## CGD with HAMMER2

Install the optional [HAMMER2 package](../../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
that matches the running GENERIC kernel and architecture. Load it before
creating or opening a HAMMER2 vault. Check for the `hammer2` VFS entry
with `modstat`.

```sh
sudo /usr/sbin/pkg_add ./netbsd-hammer2-VERSION.tgz
sudo /sbin/modload /usr/pkg/lib/modules/ARCH/RELEASE/hammer2.kmod
```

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

Use X11 sets for the target NetBSD release and architecture. Install `xbase`
for X11 clients. Apply fills in missing headers and Fontconfig configuration
from `xcomp` and `xetc`. It preserves existing files.

Only desktop tests require xauth, xdotool, Xvfb and the display socket.
When enabled, Apply adds a missing Xvfb from `xserver` and prepares the
root-owned `/tmp/.X11-unix` directory with mode `1777`.
Run Apply again after a reboot that clears `/tmp`. Doctor checks both the
directory and X11 prerequisites. Tests start a private authenticated display
as the login user.
