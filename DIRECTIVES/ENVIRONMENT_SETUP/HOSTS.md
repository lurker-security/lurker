# Native host profiles


| Target | Bootstrap and native install | Required profile checks |
| --- | --- | --- |
| archlinux | pacman, then pacman package install | makepkg, FUSE2/FUSE3 and Fontconfig fonts |
| debian | APT, then local DEB install | dpkg-deb, user FUSE and X11/Wayland dependencies |
| ubuntu | APT, then local DEB install | dpkg-deb and session-authorized user FUSE |
| fedora | DNF, then local RPM install | rpmbuild, native filesystem drivers and user FUSE |
| opensuse | Zypper, then local RPM install | Leap package identity, rpmbuild and FUSE development libraries |
| gentoo | Portage, then merge the local repository package | Verified distfile, package keywords, USE flags and running kernel configuration |
| freebsd | pkg, then native package add | GEOM, GELI, PEFS module, FUSE, marker5 guardian and correct 512-byte provider support |
| netbsd | pkgin or pkg_add, then native package add | CGD, WAPBL, user mounts, puffs permissions and the NTFS socket limit |
| openbsd | pkg_add | bioctl, vnconfig, two independent mirror members, native readers and trusted CryFS |
| dragonflybsd | pkg, then native package add | Native cryptsetup, dmsetup, HAMMER2 and private tcplay. |
| macos | Xcode command line tools and Homebrew, then app copy from DMG | Native arm64 tools, external macFUSE, FUSE-T FSKit, guardian and graphical login session |

For a disposable VM that retains repeated native builds, use 80 GiB as an
initial disk allowance for the OS, prerequisites, caches, work, and reports.
Increase this allowance for long campaigns. This size does not prove readiness.
Measure the actual free space on each configured filesystem before each stage.
Use the [build allocation estimates](../BUILD_AND_PACKAGING/CHECKS.md#build-stages-and-capacity)
and [QA estimates](../TEST_SUITES/PACKAGE_INSTALLATION.md#test-stages-and-capacity) for the selected operation.

## Host customizations

Use the [release delivery rules](../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions)
for nonstandard components below. Source builds describe how maintainers
prepare them. End users install the resulting packages. Verify availability
outside the development host before claiming a feature.

Use the [six Linux distribution setup profiles](LINUX.md) for package names, kernel/module configuration and host driver installation.

- **FreeBSD.** Install X11, sudo, FUSE, PEFS matching the running kernel and the [external guardian](native/freebsd/lkl/README.md) for XFS/Btrfs. Enable the user mount sysctl and device permissions. Install the `patch`, `yasm`, and `pcsc-lite` packages for source tests and native VeraCrypt builds. Supply SQLite for the selected Python. Setup checks the import and selects the matching binding, such as `py315-sqlite3` for Python 3.15. The native source tests use the guardian client source and generated headers from the setup cache. Configure the [optional shutdown service](native/freebsd/README.md) only for its assigned cohort.
  When the ports and kmods catalogs disagree, match the `FreeBSD_version` annotation of `pefs-kmod` to `sysctl -n kern.osreldate`. Keep exactly one matching version. The guardian builder can reuse the verified LKL distfile from the FreeBSD ports mirror.
  The optional APFS reader is experimental. Verify the package and read-only operation separately.
  Install `exfat-utils` to format the disposable exFAT backing for the CryFS case.
- **NetBSD.** Install the X11 sets and pkgsrc tools. Check the [puffs, perfuse and ReFUSE capabilities](native/netbsd/README.md), permit user mounts and grant the intended group access to puffs. Do not replace base libraries to qualify stable support. Provide CGD, FFS with WAPBL, and the drivers for each selected filesystem. On the assigned N06 guest, install the [ZFS shutdown hook](native/netbsd/README.md#zfs-shutdown-hook-for-n06) to export the test pool before CGD teardown. Preserve existing shutdown hooks.
  On 11.1, Apply supplies missing X11 headers, Xvfb and fonts, prepares `/tmp/.X11-unix` and raises `kern.sbmax` to at least 4194304 for libperfuse. Run Apply after a reboot if the temporary X11 directory disappeared.
- **OpenBSD.** Install the matching X sets, sudo, package tools and FUSE. Setup installs the native `uv` package for the CryFS build. Verify bioctl, vnconfig and softraid, administrator-owned CryFS and its helper. Assign two distinct scratch members for RAID1C. Package removal tests use native `procmap` to find mapped files, including files with no open descriptor. Setup preserves `/etc/sysctl.conf` and sets `kern.allowkmem=1` for startup. Setup reports a blocked capability until this value is active. Assign the VM with `allow_reboot=true`, use the managed reboot command, then verify setup. Do not lower the securelevel. See https://man.openbsd.org/procmap and https://man.openbsd.org/sysctl.conf and https://man.openbsd.org/securelevel.
  Apply supplies a missing `Xvfb` from the pinned OpenBSD 8.0 amd64 `xserv80` set and prepares the private display socket directory. It preserves an existing executable.
  Install `pcsc-lite` for the VeraCrypt package build. The base system supplies FUSE and its pkg-config data.
  Install `gpatch`. Setup selects `/usr/local/bin/gpatch` as `patch` in the lab workspace for source tests.
  Install `gcc`, `binutils`, `gsed` and `coreutils` for the OpenBSD LKL tool check. It compiles one object with `egcc` and reads the object format with GNU `objdump`.
  Select native readers by default. Evaluate packaged APFS and XFS readers separately for experimental read-only import.
  Setup installs `ntfs_3g` and `exfat-fuse` for writable NTFS and exFAT. These packages supply `mkntfs`, `ntfs-3g`, `mkexfatfs`, and `mount.exfat-fuse`.
  Check the build account's per-process data limit with `ulimit -Hd`. On OpenBSD 8.0 the default 1536 MiB limit can exhaust memory while compiling the desktop app. The stock `build` class provides 2560 MiB. For a dedicated build login using the default class, run `sudo /usr/sbin/usermod -L build "$(id -un)"` in that account. Reconnect over SSH and check `id -c` and `ulimit -Hd` (2621440 KiB) before Apply. Setup records both limits in bytes and leaves login classes under administrator control.
- **DragonFly BSD.** Use the stable [reference system](../TEST_SUITES/SCOPE.md).
  Install repository Rust and Python. Check the native cryptsetup,
  dmsetup and HAMMER2 tools.
  Use the stock device mapper for LUKS1 and private tcplay VeraCrypt.
  Build supplies the wrapper. The stable profile omits writable FUSE and
  directory engines. Revisit those capabilities through the
  [filesystem catalog](../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).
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
extension for directory engines. The administrator handles any required
Reduced Security setting in macOS Recovery. Lurker does not install these
runtimes. Enable File System Extensions in System
Settings. FSKit needs macOS 26 or later. The current gocryptfs build checks for the
versioned FUSE-T 1.2.9 helper. On upgrade, refresh the helper path in
Setup, the packager and native checks together. Verify the installed
helper and local FSKit transport before changing the requirement.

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
- [exFAT macFUSE backing driver](native/macos/exfat-macfuse.md)
- [Native guardian and XFS/Btrfs tools](native/macos/lkl-macfuse.md)

The experimental [ext4](native/macos/fuse-ext2-macfuse.md) and
[UFS2](native/macos/fuse-ufs.md) writers carry data-loss warnings.
Keep them out of default Setup. Evaluate packaged versions on
disposable fixtures only.

For opt-in logout and shutdown integration see [managed close hooks](SHUTDOWN.md).

## DragonFly native Go component inputs

The retained [Y03 adapter checks](../TEST_SUITES/platforms/DRAGONFLYBSD.md)
and CryFS blockstore controls belong to the inactive
[DragonFly directory work](../ROADMAP/DRAGONFLY_DIRECTORY_ENCRYPTION/README.md).
Do not prepare those source caches, FUSE headers or tools for stable
Setup or Build. The Go tools used by the age interoperability probe
serve a separate purpose.
