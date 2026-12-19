# NetBSD storage prerequisites

Environment Setup leaves the base libraries in `/usr/lib` intact. The
[NetBSD package](../../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
supplies private puffs, ReFUSE, perfuse and perfused. The installed tests
check the mapped provider files and access-policy versions.

## CryFS

Enable `vfs.generic.usermount=1` and grant the login group read/write
access to `/dev/puffs` (the `/dev/putter` device). Keep the device restricted
to the intended group. Lurker checks both settings before changing vault
data. Shared writable mappings and SQLite WAL remain unsupported.

## CGD with exFAT

Install `fuse-exfat` for `mkexfatfs`, `exfatfsck` and `mount.exfat-fuse`.
Keep space for a sparse, temporary filesystem template under `/var/tmp`.
It holds only the initial empty filesystem metadata.

## CGD with HAMMER2

Install the optional [HAMMER2 package](../../../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
that matches the running GENERIC kernel and architecture. Load it before
creating or opening a HAMMER2 vault. Check for the `hammer2` VFS entry
with `modstat`. This example uses the current builder's NetBSD 11.1 amd64
artifact. On upgrade use the new matching package and module path.

```sh
sudo /usr/sbin/pkg_add ./netbsd-hammer2-1.2.13.tgz
sudo /sbin/modload /usr/pkg/lib/modules/amd64/11.1/hammer2.kmod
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

Install the native `xbase` set for X11 clients and xauth. On NetBSD 11.1
amd64, Apply fills in missing X headers, Fontconfig configuration and Xvfb
from the pinned `xcomp`, `xetc` and `xserver` release sets. Extraction keeps
existing files. The package profile supplies DejaVu fonts and xdotool.
See https://ftp.netbsd.org/pub/NetBSD/NetBSD-11.1/amd64/INSTALL.html

Apply creates the root-owned `/tmp/.X11-unix` directory with mode `1777`.
Run Apply again after a reboot that clears `/tmp`. Doctor checks both the
directory and X11 prerequisites. Tests start a private authenticated display
as the login user.
