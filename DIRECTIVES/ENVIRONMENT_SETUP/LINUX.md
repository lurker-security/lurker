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
| Arch Linux | Install base-devel including makepkg, cryptsetup, btrfs-progs, fuse2/fuse3, util-linux and fonts. Select headers matching the booted kernel. | The login user can run makepkg and access FUSE. The loaded UFS module supports writes. |
| Debian | Install the native compiler toolchain, dpkg-deb, cryptsetup-bin, btrfs-progs, util-linux, mount and the FUSE 2/3 development libraries. Install `libcurl4-openssl-dev` for CryFS, `fontconfig` for DEB installation, and `gpgv` for the release-signature tests. Build and install the corrected UFS2 driver. Use a HAMMER2 module that matches the running kernel for the HAMMER2 tests. | dpkg-deb is available and the installed helper resolves the corrected host driver. |
| Ubuntu | Install the DEB tools and dependencies as for Debian. For UFS1, provide the FreeBSD formatter as `makefs-freebsd` on the operator's path. Configure UFS write support for the booted kernel. Use a normal login session with a FUSE mountpoint permitted by the host's policy. | The UFS1 formatter and write-enabled module are available. The external UFS2 driver is usable under its intended identity. |
| Fedora | Install rpm-build, matching kernel-devel, cryptsetup, btrfs-progs, fuse/fuse3 and their development headers. Configure writable UFS and install the corrected UFS2 driver. | rpmbuild works as the login user and the module vermagic matches the running kernel. |
| openSUSE Leap | Install rpm-build, cryptsetup, btrfsprogs, libfuse2, FUSE3 development tools, `libboost_filesystem-devel`, and `libcurl-devel`. Select the writable UFS module for the running kernel and install the corrected UFS2 driver. | Zypper identifies the correct Leap package set and both filesystem drivers are available. |
| Gentoo | Provide Portage, the native toolchain and kernel sources/config. Enable X and Wayland for libxkbcommon. Register the local package repository and verified distfile as described in [Portage packaging](../BUILD_AND_PACKAGING/packaging/linux-native-packaging.md#gentoo-portage). | Portage accepts the package's architecture keyword and USE dependencies. The booted kernel exposes the selected UFS/device route. |

## Kernel and filesystem preparation

For stable support use the distribution kernel and packages available to
users, including Debian `contrib`. [Supported configuration](../SPECS/DEVELOPMENT.md#kernel-integration-boundary)
includes enabling modules and regenerating the initramfs. The version pins
and source builds below describe lab prerequisites. Leave any recipe that
requires an experimental kernel or manual kernel patch inactive. A locally
compiled module alone cannot establish stable availability.

The pinned HAMMER2 and OpenZFS builders target Linux 7.3 with matching
headers. HAMMER2 requires 7.3 or newer and OpenZFS 2.4.5 supports through
7.3. Keep the previous boot entry when installing a second kernel. Check the
new image and initramfs, then use the [guest reboot command](TOOL.md)
with the expected release before running Apply. Setup works against
`uname -r` and leaves kernel selection to the operator.

Apply prefers installed drivers and utilities. Its [filesystem recipes](../../tools/environment/scripts/)
build missing APFS, HAMMER2, OpenZFS and NTFS3 components and supply
write-enabled UFS when the distribution ships a read-only module.
The UFS and NTFS3 recipes use the kernel package's own sources or a
checksum-pinned upstream release. Supply matching sources when the running
release has no pin. Builds run as the login user. Setup checks module names
and vermagic, publishes under `/lib/modules/RELEASE/updates/lurker`, runs
`depmod` and checks the selected files again. It preserves vendor modules,
loaded drivers, existing utilities and site signature policy. Verify and
Doctor inspect the result without compiling or loading modules.

For Ubuntu use `apfs-dkms`, `apfsprogs` and `zfsutils-linux` with the
distribution kernel. For UFS1, check the selected module, since the boot
configuration may still say `CONFIG_UFS_FS_WRITE` is disabled. Confirm actual
writes with a writable `ufstype=44bsd` mount and a payload check after
reopen. See [distribution check D03](../TEST_SUITES/platforms/LINUX.md#distribution-checks).

On Debian, Apply selects the exact header version for the running image.
For a Debian 13 host on 6.12, use the signed `trixie-backports` repository
to install `linux-image-7.3.4+deb13-amd64` and `linux-headers-7.3.4+deb13-amd64`
together. Use `apt-get -s --no-remove --no-install-recommends -t trixie-backports install`
with both names to check dependencies including `linux-base` first. Install
the reviewed transaction without `-s`. The 7.3.4 packages use
`linux-base=4.17~bpo13+1`.

On Fedora, setup selects the DNF `kernel-devel` package for the exact running
kernel release and architecture. It verifies the installed header release marker
after installation. If the exact package is unavailable, setup reports the
blocked header capability. Verify reads the installed marker without running DNF.

> **Inactive Gentoo testing reference.** Keep this recipe out of stable setup.
> The `~amd64` recipe selects `=sys-kernel/gentoo-kernel-bin-7.3.9`
> and `=virtual/dist-kernel-7.3.9` in a separate `package.accept_keywords` file.
> Check the plan with `emerge --pretend --usepkg --getbinpkg --oneshot --autounmask=n =sys-kernel/gentoo-kernel-bin-7.3.9`.
> Install without `--pretend`. If installkernel has no GRUB hook, regenerate
> `/boot/grub/grub.cfg` with `grub-mkconfig` and verify both entries with
> `grub-script-check`. The new slot supplies its own prepared module headers.

For Leap 16.1, the signed backport repository is
https://download.opensuse.org/repositories/Kernel:/stable:/Backport/16.0/
Use the same build of `kernel-default` and `kernel-default-devel` (x86_64)
and `kernel-devel` and `kernel-source` (noarch). For example,
`7.3.8-lp160.8.1.g8efe891` boots as `7.3.8-lp160.8.g8efe891-default`.
Verify the Kernel project key, all four RPM signatures and the common GIT
revision. Check `rpm -i --test` with those files before using `rpm -i`
to install alongside the existing kernel. Preserve the distribution repositories.

## Distribution packages and host tools

For openSUSE Leap 16.1 keep the installed `zlib-ng-compat-devel` provider.
It supplies the zlib headers and pkg-config data. Setup identifies the package that owns the running kernel image.
It selects `kernel-devel`, `kernel-source` and `kernel-default-devel` from that package's version
and source revision. It checks the native package plan before installation.
The plan must preserve existing packages and the boot kernel. Setup freezes the
development files and approved auxiliary packages in its operation record.
Repeat setup preserves this package list. Verification checks each frozen
version and architecture. Apply setup to restore a missing managed package.
An unavailable matching cohort remains blocked. Preserve a custom kernel.

For native NTFS and UFS tests on Leap, check which modules the running kernel
provides. If the installed kernel has no suitable module, the administrator
can use the corresponding `kernel-source` and development package versions
to build the required module. Use a compiler that matches the kernel build.
Follow the site's module-loading policy. The tests verify the mounted file
system and its data after reopen.

For Leap release builds, keep the runtime license from the selected Go RPM.
The RPM can put its license in `/usr/share/doc/packages/go/<version>`.
The release command checks the RPM owner of the compiler and the license.
Install `java-25-openjdk-jmods` for Cryptomator. The JDK development package
installs the compiler and the linker. The JMOD package supplies the modules
that the linker puts in the private Java runtime.
For D05, setup checks `makefs-freebsd` in an administrator-controlled directory.
If the formatter is absent, setup builds and installs the pinned port. Setup
creates regular test images to check UFS1 and UFS2 output. Supply a non-root
`nobody` account with a different UID
and GID from the operator. The case uses the native `setpriv` command to check
access under that identity after reopen. See [distribution check D05](../TEST_SUITES/platforms/LINUX.md#distribution-checks).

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

For Gentoo D06, provide the FreeBSD formatter as `makefs-freebsd` in an
administrator-controlled directory. Supply the UFS module for the running
Gentoo kernel. Build the module with `CONFIG_UFS_FS_WRITE` and follow the
site's module signature policy. The boot kernel configuration and selected
module can differ when the site supplies a replacement. The case records
both and verifies writes after reopening its assigned loop device.
See [distribution check D06](../TEST_SUITES/platforms/LINUX.md#distribution-checks).

Use `uname -r` and the module's vermagic to match each kernel cohort. Check FUSE device access as the login user. Install [the external userspace filesystem helper](native/linux-userspace/HOST_FILESYSTEM.md) and [the UFS2 driver](native/linux-ufs2/README.md) when their cases are selected. Stage encryption engines privately. Supply filesystem formatters/drivers on the host, including compatible HAMMER2 and OpenZFS modules where required. The native package builder defines the target's complete runtime dependency list in `tools/build/packaging/build-linux-package.py`.

For the native exFAT cases, provide `mkfs.exfat` from `exfatprogs` and the exFAT driver for the running kernel. Setup records the driver as `kernel.module.exfat`. The suite checks the formatter before it creates a test container.
