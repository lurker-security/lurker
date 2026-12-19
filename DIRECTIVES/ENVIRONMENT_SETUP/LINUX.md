# Linux development hosts

Install the [common build tools](COMMON.md) on each x86_64 host. Prepare both a login-user FUSE session and scoped administrator access for disk operations. Install X11/Wayland, xkbcommon, Fontconfig and a font for the desktop. Use the native distribution package for the installed-product qualification.
Setup checks `xkbcommon`, `xkbcommon-x11`, and `wayland-client` separately through
the selected `pkg-config`. A base xkbcommon library does not prove that its X11
development interface or the Wayland client interface is available.
On Fedora, Arch Linux, and openSUSE Leap, install `ntfsprogs` for `mkntfs` and `ntfs-3g` for the userspace driver. The native NTFS test cases also need the writable kernel driver.
For the installed L07 Wayland case, provide `sway`, `swaymsg`, and `wtype`. Setup installs `sway` and `wtype` on Arch Linux, Debian, Fedora, openSUSE Leap, and Ubuntu. On openSUSE Leap, setup uses `sway-branding-upstream` for the private compositor. The case starts a private display under the test account.

For Debian and Gentoo, Apply checks that direnv supports `status --json`
and explicit denials. With older native packages it selects a verified
upstream binary for the workspace. It preserves existing denials.

| Host | Install and configure | Ready when |
| --- | --- | --- |
| Arch Linux | Install base-devel including makepkg, cryptsetup, btrfs-progs, fuse2/fuse3, util-linux and fonts. | The login user can run makepkg and access FUSE. |
| Debian | Install the native compiler toolchain, dpkg-deb, cryptsetup-bin, btrfs-progs, util-linux, mount and the FUSE 2/3 development libraries. Install `libcurl4-openssl-dev` for CryFS, `fontconfig` for DEB installation, and `gpgv` for the release-signature tests. | dpkg-deb is available and FUSE works under the login account. |
| Ubuntu | Install the DEB tools and dependencies as for Debian. | The login session permits a FUSE mountpoint. |
| Fedora | Install rpm-build, cryptsetup, btrfs-progs, fuse/fuse3 and their development headers. | rpmbuild works as the login user. |
| openSUSE Leap | Install rpm-build, cryptsetup, btrfsprogs, libfuse2, FUSE3 development tools, `libboost_filesystem-devel`, and `libcurl-devel`. | Zypper identifies the Leap package set and rpmbuild works. |
| Gentoo | Provide Portage and the native toolchain. Enable X and Wayland for libxkbcommon. Register the local package repository and verified distfile as described in [Portage packaging](../BUILD_AND_PACKAGING/packaging/linux-native-packaging.md#gentoo-portage). | Portage accepts the package's architecture keyword and USE dependencies. |

## Kernel and filesystem preparation

Use the current stable distribution kernel. Install the platform's
supported cryptsetup and prefer official filesystem packages. The
[repository rules](../SPECS/DEVELOPMENT.md#filesystem-sources) include
Debian `contrib` and Gentoo's stable source and binary packages. Do not
enable testing keywords, the AUR or a Launchpad PPA to fill a gap.

The [Setup worker](../../tools/environment/src/lurker_lab/environment/worker.py)
checks `dm_crypt`, `btrfs`, `ext4`, `xfs`, `exfat`, `fuse` and `ntfs3`.
It does not install a kernel, replace host drivers or require headers
for external module builds. A supported distribution package may
automatically build a matching module. Apply the [kernel policy](../SPECS/DEVELOPMENT.md#kernel-integration-boundary)
to build hosts as well as user machines.

**OpenZFS** is optional for Lurker. The Ubuntu development profile
requests `zfsutils-linux` through APT. The standard Linux module check
does not require ZFS. For a ZFS case, verify the package origins,
running kernel, matching module and compatible native tools together.
Keep the [optional installation checks](../PLAN/OPTIONAL_STORAGE.md#filesystem-support)
separate from general readiness. A leftover module cannot establish
support. Do not switch kernels or install a newer upstream pin to pass
a case. If official packages are missing, evaluate a supported upstream
package for the same stable kernel.

The [standalone ZFS builder](../../tools/environment/scripts/build-linux-zfs.py)
pins upstream source and builds modules against the running kernel.
The [filesystem module builder](../../tools/environment/scripts/build-linux-fs-module.py)
can rebuild NTFS3 or UFS with different options. The [legacy installer](../../tools/environment/src/lurker_lab/environment/linux_drivers.py)
can put these builds on a host. The standard Setup and Build workflows
do not invoke these recipes. Keep them out of release preparation.
Their pins do not select the next release's kernel or filesystem versions.

Use native drivers for ordinary ext4, Btrfs, XFS, exFAT and NTFS cases.
Keep the distribution's NTFS3 and UFS configuration. Do not rebuild
them with extra write options. For a missing filesystem such as HAMMER2,
use the [experimental delivery rules](../SPECS/DEVELOPMENT.md#experimental-filesystem-support).
The [standalone builder](../../tools/environment/scripts/build-linux-hammer2.py)
can stage a module and formatter. Setup does not install them. Require
an installable package before counting a test as release evidence.

Check FUSE device access as the login user. Install the
[external userspace filesystem helper](native/linux-userspace/HOST_FILESYSTEM.md)
where selected. Its embedded LKL build produces a userspace program
and leaves the booted kernel and its modules intact. Stage encryption
engines privately. Supply native formatters and drivers on the host. See `tools/build/packaging/build-linux-package.py`
for runtime dependencies.

## Distribution packages and host tools

For openSUSE Leap 16.1 keep the installed `zlib-ng-compat-devel` provider.
It supplies the zlib headers and pkg-config data.

For Leap release builds, keep the runtime license from the selected Go RPM.
The RPM can put its license in `/usr/share/doc/packages/go/<version>`.
The release command checks the RPM owner of the compiler and the license.
Install `java-25-openjdk-jmods` for Cryptomator. The JDK development package
installs the compiler and the linker. The JMOD package supplies the modules
that the linker puts in the private Java runtime.

For Gentoo bootstrap, resolve the native repository path with `portageq get_repo_path / gentoo`.
If its profiles are absent, run `emerge-webrsync` before installing the initial packages.
Use `emerge --noreplace --usepkg --getbinpkg` for those packages. Keep native snapshot and binary-package signature verification enabled.
Preserve the original bootstrap job and lock after an unresolved or failed action.
Before package selection, setup creates the scoped file `/etc/portage/package.use/zz-lurker-lab`.
It enables X for libglvnd, X and Wayland for Mesa and libxkbcommon, Vulkan for
the matching Mesa binary and HarfBuzz for FreeType. Xorg uses `xvfb -elogind`
to preserve the existing PAM login configuration. Setup builds the pinned
`wtype` tool if missing.
Keep unrelated configuration files. A conflicting managed file, unsafe path, or
file-form `package.use` requires reconciliation before setup can continue.
The native administrator checks the current machine lock before publication.
The setup receipt retains this change across a package-stage interpreter restart.

For a Gentoo gocryptfs package, use a Go compiler with its runtime license.
If the native package omits the license, setup selects a verified Go SDK
with its own runtime license. Setup preserves an explicit compiler selection.
For a selected compiler with a separate notice directory, set
`LURKER_GO_LICENSE_DIR` in the target build environment. Setup records the
selected compiler and license digests.

For a Gentoo Cryptomator package, use a JDK 25 or later that can create the
required runtime image. Setup runs `jlink` and checks the modules in this image.
If the native JDK fails this check, setup installs a verified Eclipse Temurin
JDK 25 in the login user's cache. Setup records the archive digest and the
linker result. An explicit `java` executable in the host inventory stays
selected. If this executable fails the check, select a JDK that can create
the image, or remove the selection and run setup again.

For the native exFAT cases, provide `mkfs.exfat` from `exfatprogs` and the exFAT driver for the running kernel. Setup records the driver as `kernel.module.exfat`. The suite checks the formatter before it creates a test container.
