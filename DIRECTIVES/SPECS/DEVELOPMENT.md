# Development policy

The specifications in `DIRECTIVES/` and `docs/` take precedence over
current code, scripts and tests. Use the [support catalog](CATALOGS/README.md)
for scope and [plans](../PLAN/) for implementation gaps.

Apply the [minimal filesystem footprint](ARCHITECTURE.md#minimal-filesystem-footprint)
rule to every product change. For each automatic write, check why it is
necessary, where it goes and when it is removed. Include writes by dependencies.

Edit on the coordinator. [Prepare](../ENVIRONMENT_SETUP/README.md),
[build](../BUILD_AND_PACKAGING/README.md) and [test](../TEST_SUITES/README.md)
on the target by default. Commit coherent changes and identify the revision tested.

## Native OS defaults

Use a fresh installation of the target OS as the baseline for Environment
Setup, Ansible, Build and Test Suites. A host prepared by a provisioner or
an earlier run cannot establish the OS defaults.

- Check the capability that the operation needs. Accept an existing safe
  configuration regardless of which tool prepared it.
- Prefer the native setting, then a setting for the current process or
  workspace. Change a system setting only when a required operation needs
  it. Limit the change to the affected account or feature where possible.
- Keep privileged paths under administrator control. Check ownership,
  write access and links. Require a specific group only when it protects
  access or the native interface requires it.
- Setup and Ansible prepare prerequisites. Build and Test Suites report
  missing prerequisites. They do not change persistent host policy.
  Keep temporary grants and cleanup under the operation that owns them.

## Development files

For Build, Packaging and Test Suites, prefer `/srv/build/lurker/` on the
coordinator and build hosts. Group work files, caches, artifacts, logs,
test fixtures and reports under this directory where practical. Other
locations are permitted.

## Release targets

Build and test the native package for each of the [eleven targets](CATALOGS/README.md#platforms)
on the latest stable OS with updates, or current stable packages on rolling systems.

## Dependency versions

Setup, Build and QA use version-controlled dependency files. Keep dependency
pins out of scripts, tests, `DIRECTIVES/` and `docs/`.

- **OS-managed packages** — The [target profiles](../ENVIRONMENT_SETUP/INVENTORY.md#setup-recipes)
  identify the supported OS release and packages. Let the native package
  manager select stable updates. Specify a minimum (`>=`) only when needed.
- **Bundled components** — Select sources once per release. Record each
  exact upstream version or revision, checksum and applicable patches in
  the dependency manifest or an existing lockfile. Refresh these inputs
  for newer stable releases.

## Release updates

When upgrading a bundled encryption engine, open a vault or decrypt a
file created by the previous release. Use the original credentials and
compare the recovered contents with the original.

## Encryption sources

- **Wrap** platform facilities and tightly coupled modules at the latest
  stable version supported by the target OS. Examples include LUKS,
  Apple Encryption, FreeBSD PEFS and DragonFly BSD's `tcplay` for VeraCrypt.
  GnuPG and OpenSSL CMS use optional installed tools.
- **Bundle** portable engines such as age and, where needed, VeraCrypt.
  Include the upstream source, preferably the latest stable release, and
  build it into Lurker or a private backend. Users need no separate install.

### Linux LUKS

Use the distribution's `cryptsetup` and supported system libraries wherever
they provide the required operation. Privileged LUKS1 and LUKS2 always use
system `cryptsetup` and dm-crypt. Never elevate a bundled LUKS implementation
or use one as a fallback. Both modes use system `cryptsetup` to format headers.

Keep bundled LUKS code to the minimum required for
[unprivileged file access](CATALOGS/VAULTS.md#linux-unprivileged-luks).
Document the missing system capability for each exception. Recheck the
public API when updating cryptsetup and remove private code as soon as a
system implementation preserves the same access and safety guarantees.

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

Apply the [product philosophy](ARCHITECTURE.md#product-philosophy) to each
patch, including backports. Either maintain it locally across releases
or leave the component unchanged. Assume no upstream acceptance.

Explain what users gain, what the current release lacks and which tests
verify the change on each affected platform. Prefer a Lurker adapter when
it can provide the same behavior. Changes to engine or driver internals
need a specific justification for the additional risk. A failing test
alone is insufficient.

On each dependency upgrade, recheck the need for the patch and rerun its
regression tests. Retire it when the unmodified release provides the same
behavior and passes those checks.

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

Use the target OS's stable kernel. Users can enable modules, configure
`mkinitcpio` hooks or enable Reduced Security for macFUSE on macOS.
The OS manages its own drivers. When updating an experimental driver
that Lurker supplies, verify it on the target kernel.

Use existing kernels and drivers. Never require a testing kernel, custom
kernel patch or manual driver build. Embedded LKL runs in userspace.
