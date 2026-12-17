# Native host profiles


| Target | Bootstrap and native install | Required profile checks |
| --- | --- | --- |
| archlinux | pacman, then pacman package install | Matching kernel headers, write-enabled UFS, FUSE2/FUSE3 and Fontconfig fonts |
| debian | APT, then local DEB install | dpkg-deb, matching kernel modules, corrected UFS2 driver and X11/Wayland dependencies |
| ubuntu | APT, then local DEB install | dpkg-deb, booted UFS write module, corrected UFS2 and session-authorized user FUSE |
| fedora | DNF, then local RPM install | rpmbuild, matching kernel-devel, filesystem drivers and user FUSE |
| opensuse | Zypper, then local RPM install | Leap package identity, rpmbuild, UFS module configuration and native UFS2 driver |
| gentoo | Portage, then merge the local repository package | Verified distfile, package keywords, USE flags and running kernel configuration |
| freebsd | pkg, then native package add | GEOM, GELI, PEFS module, FUSE, marker5 guardian and correct 512-byte provider support |
| netbsd | pkgin or pkg_add, then native package add | CGD, WAPBL, ReFUSE/puffs permissions and the corrected native libraries |
| openbsd | pkg_add | bioctl, vnconfig, two independent mirror members, native readers and trusted CryFS |
| dragonflybsd | pkg, then native package add | Native cryptsetup, dmsetup, HAMMER2 and private tcplay. Check writable FUSE separately. |
| macos | Xcode command line tools and Homebrew, then app copy from DMG | Native arm64 tools, external macFUSE, FUSE-T FSKit, guardian and graphical login session |

For a disposable VM that retains repeated native builds, use 80 GiB as an
initial disk allowance for the OS, prerequisites, caches, work, and reports.
Increase this allowance for long campaigns. This size does not prove readiness.
Measure the actual free space on each configured filesystem before each stage.
Use the [build allocation estimates](../BUILD_AND_PACKAGING/CHECKS.md#build-stages-and-capacity)
and [QA estimates](../TEST_SUITES/PACKAGE_INSTALLATION.md#test-stages-and-capacity) for the selected operation.

## Host customizations

Use the [six Linux distribution setup profiles](LINUX.md) for package names, kernel/module configuration and host driver installation.

- **FreeBSD.** Install X11, sudo, FUSE, PEFS matching the running kernel and the [external guardian](native/freebsd/lkl/README.md) for XFS/Btrfs. Enable the user mount sysctl and device permissions. Install the `patch`, `yasm`, and `pcsc-lite` packages for source tests and native VeraCrypt builds. Supply SQLite for the selected Python. Setup checks the import and selects the matching binding, such as `py315-sqlite3` for Python 3.15. The native source tests use the guardian client source and generated headers from the setup cache. Configure the [optional shutdown service](native/freebsd/README.md) only for its assigned cohort.
  When the ports and kmods catalogs disagree, match the `FreeBSD_version` annotation of `pefs-kmod` and `hammer2` to `sysctl -n kern.osreldate`. Keep exactly one matching version of each. The guardian builder can reuse the verified LKL distfile from the FreeBSD ports mirror.
  Install the native `libfsapfs` package for the read-only APFS import case.
  Install `exfat-utils` to format the disposable exFAT backing for the CryFS case.
- **NetBSD.** Install the X11 sets and pkgsrc tools. Check the [puffs, perfuse and ReFUSE capabilities](native/netbsd/README.md), permit user mounts and grant the intended group access to puffs. Do not replace base libraries to qualify stable support. Provide CGD, FFS with WAPBL, and the drivers for each selected filesystem. On the assigned N06 guest, install the [ZFS shutdown hook](native/netbsd/README.md#zfs-shutdown-hook-for-n06) to export the test pool before CGD teardown. Preserve existing shutdown hooks.
  On 11.1, Apply supplies missing X11 headers, Xvfb and fonts, prepares `/tmp/.X11-unix` and raises `kern.sbmax` to at least 4194304 for libperfuse. Run Apply after a reboot if the temporary X11 directory disappeared.
- **OpenBSD.** Install the matching X sets, sudo, package tools and FUSE. Setup installs the native `uv` package for the CryFS build. Verify bioctl, vnconfig and softraid, administrator-owned CryFS and its helper. Assign two distinct scratch members for RAID1C. Package removal tests use native `procmap` to find mapped files, including files with no open descriptor. Setup preserves `/etc/sysctl.conf` and sets `kern.allowkmem=1` for startup. Setup reports a blocked capability until this value is active. Assign the VM with `allow_reboot=true`, use the managed reboot command, then verify setup. Do not lower the securelevel. See https://man.openbsd.org/procmap and https://man.openbsd.org/sysctl.conf and https://man.openbsd.org/securelevel.
  Install `pcsc-lite` for the VeraCrypt package build. The base system supplies FUSE and its pkg-config data.
  Install `gpatch`. Setup selects `/usr/local/bin/gpatch` as `patch` in the lab workspace for source tests.
  Install `gcc`, `binutils`, `gsed` and `coreutils` for the OpenBSD LKL tool check. It compiles one object with `egcc` and reads the object format with GNU `objdump`.
  Install `libfsapfs` and `libfsxfs` from the native package repository. These packages supply the read-only APFS and XFS mount tools for V03 and O05. Use the base `mount_ext2fs` for compatible ext4 images.
  Setup installs `ntfs_3g` and `exfat-fuse` for writable NTFS and exFAT. These packages supply `mkntfs`, `ntfs-3g`, `mkexfatfs`, and `mount.exfat-fuse`.
  Check the build account's per-process data limit with `ulimit -Hd`. On OpenBSD 8.0 the default 1536 MiB limit can exhaust memory while compiling the desktop app. The stock `build` class provides 2560 MiB. For a dedicated build login using the default class, run `sudo /usr/sbin/usermod -L build "$(id -un)"` in that account. Reconnect over SSH and check `id -c` and `ulimit -Hd` (2621440 KiB) before Apply. Setup records both limits in bytes and leaves login classes under administrator control.
- **DragonFly BSD.** Use the stable [reference system](../TEST_SUITES/SCOPE.md).
  Install repository Rust, Python, cryptsetup, dmsetup and HAMMER2 tools.
  Build the private tcplay wrapper. Keep normal kernel storage settings.
  The current build profile also pulls in libfuse2, fusefs-exfat, exfat-utils
  and native `jextract` for Cryptomator's Java bindings.
  On 6.4.2, native LUKS1/UFS1 works but `fuse.ko` is absent. Leave operations
  requiring writable FUSE unavailable. Setup currently flags the missing
  module. Do not follow its suggestion to switch to a development OS.
  If pkg lacks age or direnv, Apply builds the pinned tools with native Go
  and its public checksum database in the login user's SDK cache.
  Supply SQLite for the selected Python. For example, Python 3.14 uses `py314-sqlite3`. Setup reuses a working binding. Install `patch` from the native repository. Setup gives its GNU executable the command name `patch` in the lab workspace for source tests and native builds.
  Setup checks `/dev/mapper/control` and the `crypt` and `linear` device-mapper targets. Apply loads the stock `dm`, `dm_target_crypt`, and `dm_target_linear` modules if they are necessary. Verify checks the current boot. If the targets are missing after a reboot, apply setup again before the LUKS1 and VeraCrypt tests.
  For login-user Xvfb tests, provide `/tmp/.X11-unix` as a directory owned by root and wheel, with mode `01777`.
  Setup creates this standard directory or corrects its ownership and mode. Preserve its contents. Reject a symlink or another file type.
- **macOS.** Prepare the [build tools and FUSE runtimes](#macos-tools-and-fuse-runtimes). Provide a graphical login for desktop controls. Never reboot or shut down the shared Mac. Assign scratch images and only explicitly identified USB resources.
  The setup receipt records the suite's selected Python and its Accessibility approval when a graphical session is available. The login-session result establishes console and graphical-domain access. The [desktop case checks approval](../TEST_SUITES/DESKTOP_WINDOW.md#macos-window-lifecycle) again before application launch. Give the assigned Python approval from the graphical session to run that case.
  For the [native helper observation control](../TEST_SUITES/DESKTOP_INPUT.md#macos-helper-execution-control), assign a Mac with `/usr/bin/eslogger` and support for `--select`. The site administrator manages Full Disk Access for the responsible SSH session in the macOS Remote Login settings. Setup leaves these settings under administrator control.
  Use the Homebrew `gpatch` formula for GNU patch. Setup selects `/opt/homebrew/bin/gpatch` for native builds and source tests.
  Set up the Homebrew `libomp` formula for the CryFS build. Its CMake configuration checks `/opt/homebrew/opt/libomp/lib/libomp.dylib` on arm64.

On stock NetBSD 11.1 amd64, setup uses the base `/usr/sbin/pkg_add` if pkgin is absent.
It selects this repository for the initial pkgin installation:
https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/amd64/11.0/All
The native package supplies its repository configuration.
Setup then runs `pkgin -y update` before installing Git, Python, and the other initial tools.
Setup installs the pkgsrc `patch` package and selects `/usr/pkg/bin/gpatch` as `patch` for build and source tests.
Keep the native HTTPS and package verification policy. Preserve an unresolved bootstrap and its lock.
If the NetBSD catalog offers multiple versions, use `pkgin -n -p install PACKAGE`
to obtain the native selection without installation. Freeze that selected version.
Do not substitute lexical version ordering for pkgin policy.
Record the repository configuration and optional `preferred.conf` content and hashes.
Read root-private configuration with native administrator tools. Keep its permissions.

Current Linux packages use the [separately installed filesystem helper](native/linux-userspace/HOST_FILESYSTEM.md) for unprivileged VeraCrypt.
Install the native PC/SC development headers and `libpcsclite` pkg-config metadata for these builds.
Use `pcsclite` on Arch, `libpcsclite-dev` on Debian and Ubuntu, `pcsc-lite-devel` on Fedora and openSUSE,
and `sys-apps/pcsc-lite` on Gentoo. Keep these packages explicit in the setup profiles.
For DragonFly and OpenBSD, use the supported system Rust toolchain. Honor site tool paths on every target.
On Rustup hosts, Doctor, Setup and Build use the workspace toolchain if one is installed.
Otherwise, they reuse the SSH login's installed toolchain from `RUSTUP_HOME` or `~/.rustup`.
Cargo caches stay in the workspace. If Rustup returns an empty active toolchain name,
Doctor reports the missing selection and continues checking other prerequisites.
After package installation, OpenBSD selects the native `eopenssl` alias or the
available `eopenssl40` or `eopenssl35` program. An explicit site path takes priority.
Record the selected program and matching libcrypto in the setup receipt.
Test each optional tool's actual operation. A matching executable name or version string alone is insufficient.

## DragonFly writable FUSE reference (inactive)

Keep this configuration for research only. Do not build or use it for
current releases. DragonFly 6.5-DEVELOPMENT revision `9f0e625c6f` includes
`fuse.ko` and requires a matching GENERIC kernel and base system. The
upgrade procedure at https://www.dragonflybsd.org/docs/handbook/Upgrading/
uses `make build-all` and `make install-all` from `/usr/src` with a recovery
copy and console access. The retained workflow covers patched gocryptfs/Go-FUSE,
CryFS and the private Cryptomator runtime. Apply loads and persists the module
and enables access to `/dev/fuse`.

```text
lurker-env reboot --host dragonflybsd --expected-release 6.5-DEVELOPMENT
lurker-env apply --host dragonflybsd --repo . --commit HEAD
lurker-env verify --host dragonflybsd
```

## macOS tools and FUSE runtimes

Use the native Apple silicon Homebrew installation at `/opt/homebrew`.

```sh
lurker-env doctor --host macos
lurker-env apply --host macos --repo /absolute/lurker
```

Doctor checks Homebrew and the Xcode command line tools over SSH before it
needs Python. It reports the Homebrew path and version when available. It
marks formula checks as unchecked if it cannot read the inventory. Doctor
does not request an installation.

Apply checks the macOS SDK and clang first. If the command line tools are
absent, Apply requests installation and stops for console approval. Complete
the installation on the Mac. [Resume the operation](TOOL.md#continue-an-interrupted-operation).

Apply installs missing Homebrew with the pinned official installer. It checks
the installer size and SHA-256, runs it as the login user in noninteractive
mode and verifies the prefix and version. It reuses a working installation.
If the installation is incomplete or broken, repair it before resuming.

Apply reads the local formula versions and requests only missing requirements
through Homebrew as the login user. It checks Git, Python, uv, rustup, Rust,
GNU make, pkg-config, Go, CMake, the JDK and Maven. Homebrew can install
dependencies of the requested formulae.

Install and approve native macFUSE for VeraCrypt and the local FUSE-T FSKit
extension for directory engines. Enable File System Extensions in System
Settings. FSKit needs macOS 26 or later. The gocryptfs helper requires FUSE-T 1.2.9.

### Python tools for DMG builds

`lurker-env apply` prepares a private Python site for DMG builds.
It installs verified `ds-store` and `mac-alias` wheels with the selected Python.
The setup receipt records the wheel digests and the installed file digests.
`lurker-env verify` checks these files again.

The managed development activation exports this site through `PYTHONPATH`.
It sets `PYTHONDONTWRITEBYTECODE=1` to prevent unverified Python cache files.

For manual setup, install the dependencies in a private environment.

```sh
uv venv build/macos-dmg-tools
uv pip install --python build/macos-dmg-tools/bin/python -r tools/build/packaging/requirements-macos-dmg.txt
```

See [macOS app and DMG packaging](../BUILD_AND_PACKAGING/packaging/macos-backends.md)
for the build commands.

## macOS filesystem prerequisites

- [Tools for Apple encrypted images](native/macos/apple-filesystems.md)
- [ext4 macFUSE backing driver](native/macos/fuse-ext2-macfuse.md)
- [exFAT macFUSE backing driver](native/macos/exfat-macfuse.md)
- [UFS2 formatter and driver](native/macos/fuse-ufs.md)
- [Native guardian and XFS/Btrfs tools](native/macos/lkl-macfuse.md)


For opt-in logout and shutdown integration see [managed close hooks](SHUTDOWN.md).

## DragonFly native Go component inputs

For DragonFly Y03, put `go-inputs/` under the host's configured cache root.
Supply the pinned gocryptfs source as `gocryptfs-pinned-source.tar` and the Go module cache under `go-native-cache/mod/`.
If the system does not install `/usr/include/vfs/fuse/fuse_abi.h`, supply the pinned wire header under `base-source/sys/vfs/fuse/`.
[Build validation](../BUILD_AND_PACKAGING/CHECKS.md#source-validation) runs the native freeze and build checks with the pinned Go toolchain.

For the optional [CryFS blockstore check](../../tools/build/checks/test-dragonfly-cryfs-retained-fixes.py), set `LURKER_NATIVE_CACHE_DIR` to the native cache directory.
Under `cryfs-inputs/` in that directory, supply the pinned upstream checkout in `source/`, the matching durability-patched source in `patched/` and its native static libraries in `patched-build/`.
The check verifies the source and library digests before it compiles the blockstore fixture.
