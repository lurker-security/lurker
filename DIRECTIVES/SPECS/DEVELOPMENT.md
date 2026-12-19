# Development policy

Use the [environment setup](../ENVIRONMENT_SETUP/README.md), [build and packaging](../BUILD_AND_PACKAGING/README.md) and [test suite specifications](../TEST_SUITES/README.md). Edit on the coordinator, build on the target by default, and run tests on their native hosts. Commit coherent changes and identify the exact candidate used for qualification.

## Release targets

Lurker makes established encryption tools easy to use. For each of the
[eleven targets](CATALOGS/README.md#platforms), select a specific stable
OS release and architecture, normally the latest stable release with
current updates. For rolling systems use the current stable repositories
and record the package snapshot. Build the native binary for that target
and test the same package users install.

A user starting with that OS must be able to reproduce the tested setup.
Record the OS, kernel, package versions and origins, Lurker artifacts and
required settings. Keep compilers, observers and test fixtures separate
from runtime requirements. Recheck affected operations when the target
changes. A version in a past report does not prescribe the next release.

## Release updates

Use the regular release schedule to review changes in the stable OS
targets, official packages and bundled upstream releases. Start each
cycle with the current supported choices. Refresh the affected sources,
hashes, patches and build recipes together. Retest what changed,
including installation and upgrades from the preceding release.

Exact versions make a particular build reproducible. Review each pin
again for the next release. Keep old manifests and locks
for reproducing old builds. Avoid permanent version ceilings and system
package holds. Prefer a capability or compatible version range where
possible. When an ABI, helper path or security check requires an exact
match, update the check and its evidence alongside the component.
Document the reason for any temporary hold and revisit it each cycle.

## Encryption sources

Choose the provider per operation. A single format can use both kinds.

| Provider | Version and delivery |
| --- | --- |
| OS facility or platform-managed tool | Wrap the latest stable version supported by the target OS release, including its vendor fixes. Use the system implementation even when upstream has a newer release. |
| Portable engine normally installed separately | Include its source with Lurker and build it into the product or a private backend. Aim for the latest stable upstream release. Users install Lurker without installing that engine separately. |

Treat tightly coupled utilities and modules as one platform dependency.
A wrapped tool can be optional or require a separate native package.
[Platform requirements](CATALOGS/PLATFORMS.md#stable-installation) identify
the providers. Build tools and independent interoperability references
do not become runtime dependencies.

Review upstream releases when updating bundled sources. Pin the selected
release, verified source and patches for reproducible builds. Document
any reason to stay on an earlier supported stable release and revisit it
on updates. Never follow a moving branch or select a prerelease to gain
a feature. Follow the [release requirements](CATALOGS/PLATFORMS.md#integration-and-release-requirements)
for notices, security updates and requalification.

## Filesystem sources

1. Prefer the OS implementation and the latest stable drivers, formatters
   and utilities in its official repositories for the target release.
   Debian `contrib` and Gentoo's official source and binary repositories
   count. Ubuntu Launchpad PPAs, the Arch User Repository (AUR) and
   third-party overlays do not.
2. When the platform lacks a needed operation, prefer an established
   upstream or mainstream implementation, extension or patch. Check the
   origin, maintenance, adoption and risks of that particular operation.
   An upstream package can be appropriate even if the OS does not ship it.
3. Apply the [delivery rule](#delivery-of-patches-and-extensions) to every
   missing component. If there is no usable route, limit only the affected
   operation. Keep independently working readers and other methods available.

Use OS-provided drivers or free and open-source software. A free,
established upstream or mainstream closed-source driver is also eligible.
Exclude commercial, paid and trial drivers, including free evaluations.
Check redistribution rights separately from permission to use the driver.
These rules cover both inner filesystems and directory backings.

## Delivery of patches and extensions

Users can install a suitable package from the platform or upstream and
enable it through normal OS facilities. Document the package, supported
versions and steps. A package manager alone does not make a repository
official. An administrator can install and approve a required extension
separately, including macFUSE.

For anything unavailable through those routes, **bundle it in both the
Lurker source and the release build**. Include the source, patches,
notices and build instructions, and deliver the working component in
the product or a matching installable companion package with the release.
A source URL, an unpublished build, a helper left on a test host or a
patch users must apply themselves is insufficient. If distribution is
impossible, leave the dependent operation unavailable.

## Experimental filesystem support

A stable OS can run an experimental filesystem. Reserve this work mainly
for gaps in platform support. Prefer the ordinary Linux drivers for ext4,
Btrfs, exFAT, NTFS and XFS. Test those normal paths. Avoid experimenting
with replacements where they already work. A distinct requirement such
as mounting a regular file without elevation can justify a helper.

Linux HAMMER2 is a useful candidate. When no suitable package exists,
Lurker can bundle the upstream implementation and necessary patches,
build a matching module and tools, and deliver them for the target kernel.
Test that installation on disposable media. A separate experimental OS
or Lurker release is unnecessary.

Identify the target, operation, delivery route and known limitations.
Exercise the installed component on that stable OS. Report experimental
results separately from normal support. Respect upstream restrictions,
including read-only or disposable-data limits. Do not offer known
corrupting operations for user data. A working reader may still be useful.
Keep [archived prototypes](../../docs/research/) distinct from deliverable
experimental features.

## Kernel integration boundary

Keep the supported stable host kernel and base system. Users may need to
enable mounts, approve macFUSE and select Reduced Security in macOS Recovery,
load a matching module, or add a hook or module to `mkinitcpio` and
regenerate the initramfs. A supported package can build its module
automatically for the running kernel.

Do not build or require a testing, development or custom host kernel.
Do not ask users to patch kernel sources or compile replacement drivers
by hand. A matching upstream module supplied through the OS, upstream
or a Lurker release package is fine. Check compatibility with the running
kernel, including after updates. Do not switch kernels or force a newer
filesystem version just to pass a test.

Reuse existing drivers. Lurker supplies adapters, packaging, configuration,
authorization and lifecycle checks. Integration patches can connect those
components. Use upstream or mainstream fixes for kernel and filesystem
behavior. Lurker does not invent its own kernel or filesystem driver.
Embedded LKL runs inside a userspace helper and leaves the host kernel
untouched. Apply the same source, delivery and integrity checks to it.
