# Development policy

Use the [environment setup](../ENVIRONMENT_SETUP/README.md), [build and packaging](../BUILD_AND_PACKAGING/README.md) and [test suite specifications](../TEST_SUITES/README.md). Edit on the coordinator, build on the target by default, and run tests on their native hosts. Commit coherent changes and identify the exact candidate used for qualification.

## First-release technique boundary

Lurker makes established encryption tools easy to use. A supported feature
must work on an ordinary installation of the [target platform](CATALOGS/README.md#platforms)
with its documented prerequisites. Use the latest stable OS release with
current stable updates, or the current stable package set on a rolling
distribution. Apply the same rule to Setup, Build, native qualification
and user instructions across all eleven targets.

Evaluate the specific operation on each target. Record the actual OS,
kernel, package origins and versions in the evidence. Recheck the affected
operations when the platform changes. A release number in a test record
or build recipe describes that input and does not decide future eligibility.

Keep experimental work and its [research samples](../../docs/research/)
and [roadmap references](../ROADMAP/README.md) for reference. Do not
apply, build, install, run, test or ship it in current workflows. Keep its
dependencies out of those workflows. There is no experimental release.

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
2. If the platform lacks the required operation, look for an established
   upstream or widely deployed solution that works on the same stable OS.
   Use proven extensions, workarounds or patches. Include redistributable
   source and required patches with Lurker's source, document their
   origin, adoption and purpose, and package the result for the target. Keep
   separately approved host extensions under administrator control.
3. When no eligible implementation exists, leave that operation unavailable.
   Preserve independent methods and separately qualified readers. An
   experimental writer cannot qualify through a successful smoke test.

Use OS-provided drivers or free and open-source software. A third-party closed-source
driver is eligible only as a permanently free, established upstream or
mainstream solution for the intended use. Exclude commercial and trial
drivers, including free evaluations. Check redistribution rights separately
from permission to use the driver. These rules cover inner filesystems
and directory backings.

## Kernel integration boundary

Keep the supported stable host kernel and base system. Users may need to
enable mounts, approve macFUSE and select Reduced Security in macOS Recovery,
load a matching module, or add a hook or module to `mkinitcpio` and
regenerate the initramfs. A supported package can build its module
automatically for the running kernel.

Never require or provision a testing, development or custom kernel, a
manually patched kernel or a hand-built replacement host module. Even a
published kernel fix must reach the supported platform through its normal
update or module mechanism. Do not change kernels or force a newer
filesystem release to make an incompatible pair work.

Lurker owns adapters, configuration, authorization and lifecycle checks.
Do not implement a Lurker kernel, filesystem driver or custom driver fix.
Embedded LKL runs inside a userspace helper and leaves the host kernel
untouched. The same [filesystem source rules](#filesystem-sources) apply
to the embedded drivers. Local build and integration code may connect
existing interfaces and check I/O completion. Changes to kernel or driver
semantics need established upstream or mainstream provenance even when
they run in userspace.
