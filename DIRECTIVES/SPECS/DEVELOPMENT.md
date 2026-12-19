# Development policy

The specifications in `DIRECTIVES/` and `docs/` take precedence over
current code, scripts and tests. Use the [support catalog](CATALOGS/README.md)
for scope and [plans](../PLAN/) for implementation gaps.

Edit on the coordinator. [Prepare](../ENVIRONMENT_SETUP/README.md),
[build](../BUILD_AND_PACKAGING/README.md) and [test](../TEST_SUITES/README.md)
on the target by default. Commit coherent changes and identify the revision tested.

## Release targets

For each of the [eleven targets](CATALOGS/README.md#platforms), build and
test the binary package users install. Use the latest stable OS with updates
or current stable packages on rolling systems. Record the OS release or
rolling snapshot and architecture.

## Release updates

Review OS packages and upstream releases on the regular release schedule.
Pins reproduce a given build. Refresh sources, hashes, patches and affected
ABI checks together when upgrading. Keep any necessary compatibility pin
specific to the affected component and revisit it next release.

New creation defaults apply only to new data. When changing how Lurker
opens existing data, try a sample from the previous release with its
original credentials and metadata. Reopen the vault or decrypt the file
and compare the plaintext with the original. If access fails, fix the
adapter or defer the incompatible change. Never reinitialize the user's data.

## Encryption sources

- **Wrap** platform facilities and tightly coupled modules at the latest
  stable version supported by the target OS. Examples include LUKS,
  APFS Encrypted and FreeBSD PEFS. GnuPG and OpenSSL CMS use optional
  installed tools.
- **Bundle** portable engines such as age and VeraCrypt. Include the
  upstream source, preferably the latest stable release, and build it into
  Lurker or a private backend. Users need no separate engine installation.

## Filesystem sources

Prefer OS drivers and the latest stable tools in the target's official
repositories. Debian `contrib` and Gentoo's official source and binary
repositories count. Ubuntu Launchpad PPAs, the Arch User Repository (AUR)
and third-party overlays do not.

For missing operations, use proven upstream or mainstream drivers,
extensions and fixes. Choose OS-provided or free and open-source drivers.
Established closed-source drivers are eligible if free to use. Exclude
commercial and trial drivers. Apply this to both inner filesystems and
folder backings.

## Delivery of patches and extensions

Document any platform or upstream packages and OS settings users need.
If those cannot supply a required component, **include its source and
patches in Lurker, build it and ship it with the release**. It can be
part of the application or a matching package. Respect the
[redistribution terms](CATALOGS/PLATFORMS.md#integration-and-release-requirements).
A missing optional component limits only the operations that need it.

## Experimental filesystem support

Use experiments mainly to fill gaps such as HAMMER2 on Linux. Keep normal
Linux drivers for ext4, Btrfs, XFS, exFAT and NTFS. A distinct capability
such as unprivileged access can justify a helper.

Experimental support uses the same stable OS and delivery options.
State [what works and what is missing](CATALOGS/FILESYSTEMS.md#experimental-paths).
Respect upstream limits on writes and disposable data. Keep working
readers available when writes are unsafe.

## Kernel integration boundary

Use the supported stable kernel for builds, tests and users. Matching
modules, package-managed module builds, `mkinitcpio` hooks and macOS
Reduced Security for separately installed macFUSE are valid.
The OS manages its modules. Lurker targets the supported kernel when
building modules it ships.

Never require a testing kernel, a custom kernel patch or a manual driver
build. Lurker integrates existing kernels and drivers without writing its own.
Embedded LKL runs in userspace and leaves the host kernel intact.
