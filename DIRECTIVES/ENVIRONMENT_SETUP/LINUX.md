# Linux development hosts

Install the [common build tools](COMMON.md) on each x86_64 host. Prepare both a login-user FUSE session and scoped administrator access for disk operations. Install X11/Wayland, xkbcommon, Fontconfig and a font for the desktop. Use the native distribution package for the installed-product qualification.
Setup checks `xkbcommon`, `xkbcommon-x11`, and `wayland-client` separately through
the selected `pkg-config`. A base xkbcommon library does not prove that its X11
development interface or the Wayland client interface is available.
On Fedora, Arch Linux, and openSUSE Leap, install `ntfsprogs` for `mkntfs` and `ntfs-3g` for the userspace driver. Kernel-specific NTFS cases require the writable kernel driver.
For standalone window checks, the optional `desktop` setting adds private X11
display tools and the Wayland tools `sway`, `swaymsg` and `wtype`. On openSUSE Leap,
Setup uses `sway-branding-upstream` for the private compositor.

On Debian and Gentoo, Ansible installs verified upstream direnv in
`/srv/build/lurker/workspace/tools/bin/`. Setup checks `status --json` and preserves explicit denials.

| Host | Install and configure | Ready when |
| --- | --- | --- |
| Arch Linux | Install base-devel including makepkg, cryptsetup, btrfs-progs, fuse2/fuse3, util-linux and fonts. | The login user can run makepkg and access FUSE. |
| Debian | Install the native compiler toolchain, dpkg-deb, cryptsetup-bin, btrfs-progs, util-linux, mount and the FUSE 2/3 development libraries. Install `libcurl4-openssl-dev` for CryFS, `fontconfig` for DEB installation, and `gpgv` for the release-signature tests. | dpkg-deb is available and FUSE works under the login account. |
| Ubuntu | Install the DEB tools and dependencies as for Debian. | The login session permits a FUSE mountpoint. |
| Fedora | Install rpm-build, cryptsetup, btrfs-progs, fuse/fuse3 and their development headers. | rpmbuild works as the login user. |
| openSUSE Leap | Install rpm-build, cryptsetup, btrfsprogs, libfuse2, FUSE3 development tools, `libboost_filesystem-devel`, and `libcurl-devel`. | Zypper identifies the Leap package set and rpmbuild works. |
| Gentoo | Provide Portage and the native toolchain. Enable X and Wayland for libxkbcommon. Register the local package repository and verified distfile as described in [Portage packaging](../BUILD_AND_PACKAGING/packaging/linux-native-packaging.md#gentoo-portage). | Portage accepts the package's architecture keyword and USE dependencies. |

## Kernel and filesystem preparation

Use the distribution’s stable kernel, cryptsetup and
[official filesystem packages](../SPECS/DEVELOPMENT.md#filesystem-sources).
The [Setup worker](../../tools/lurker-env/src/lurker_env/environment/worker.py)
checks `dm_crypt`, `btrfs`, `ext4`, `xfs`, `exfat`, `fuse` and `ntfs3`.
Where the stable kernel lacks `ntfs3`, Setup accepts the distribution’s NTFS-3G.

- **OpenZFS** is optional. Setup records the native packages where
  available. Use `zfsutils-linux` on Ubuntu, `zfsutils-linux` and
  `zfs-dkms` from Debian `contrib`, or `sys-fs/zfs` and `sys-fs/zfs-kmod`
  on Gentoo. Upstream packages and package-managed module builds can fill
  gaps on the stable kernel.
- **HAMMER2** needs a matching module and formatter for
  [experimental use](../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).
  Use a suitable package or the [matching Lurker bundle](../BUILD_AND_PACKAGING/packaging/linux-native-packaging.md#optional-hammer2-bundle).
- **Unprivileged VeraCrypt** needs login-user FUSE access and
  [`lurker-fs`](native/linux-userspace/HOST_FILESYSTEM.md). Its embedded
  LKL runs in userspace.

## Distribution packages and host tools

On openSUSE Leap, keep the installed `zlib-ng-compat-devel` provider.
It supplies the zlib headers and pkg-config data.

For Leap release builds, keep the runtime license from the selected Go RPM.
The RPM can put its license in `/usr/share/doc/packages/go/<version>`.
The release command checks the RPM owner of the compiler and the license.
For Cryptomator, install the JMOD package matching the selected OpenJDK
so `jlink` can build the private Java runtime.

On Gentoo, Ansible initializes missing Portage profiles with `emerge-webrsync`.
Before an upgrade, it refreshes the repositories. It reads the effective
[USE flags](../../tools/lurker-env/ansible/playbooks/group_vars/gentoo.yml) for each required package.
It adds only missing flags to `/etc/portage/package.use/zz-lurker-lab` or
to the existing single `package.use` file. It stops for unavailable or masked
flags. Doctor checks the installed packages through Portage.

Ansible prefers binary packages and allows source builds. Only desktop
tests need the Sway and Xvfb flags and the verified `wtype` source build.
Gentoo's `dev-java/openjdk` includes the JMODs
that `jlink` uses to build Cryptomator's private runtime. Setup verifies
that it can build and start that runtime.

Ansible installs verified upstream Go under `/srv/build/lurker/workspace/tools/go/` on Debian and
Gentoo. Setup honors explicit tool paths and checks the Go minimum for
gocryptfs. On Gentoo it also checks the Go runtime license. For a separate Go
notice directory, set `LURKER_GO_LICENSE_DIR` in the target build environment.

For the native exFAT cases, provide `mkfs.exfat` from `exfatprogs` and the exFAT driver for the running kernel. Setup records the driver as `kernel.module.exfat`. The suite checks the formatter before it creates a test container.
