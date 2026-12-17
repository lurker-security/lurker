# Development policy

Use the [environment setup](../ENVIRONMENT_SETUP/README.md), [build and packaging](../BUILD_AND_PACKAGING/README.md) and [test suite specifications](../TEST_SUITES/README.md). Edit on the coordinator, build on the target by default, and run tests on their native hosts. Commit coherent changes and identify the exact candidate used for qualification.

## First-release technique boundary

Target the latest stable release of each OS. Assess each feature as if users
installed Lurker and its dependencies through the platform's package manager.
Debian `contrib` is eligible. Lurker can ship its own userspace helpers and patches
under the [packaging rules](CATALOGS/PLATFORMS.md#integration-and-release-requirements).

Keep existing experimental work, including kernel and system modifications,
in the repository. An experimental Lurker release could use it in the future.
No such release is defined. For now, do not apply, build, install, run, test
or ship experimental work. Keep its dependencies out of current workflows.
Preserve [research samples](../../docs/research/) and their
[roadmap references](../ROADMAP/README.md) until explicitly reconsidered.

## Kernel integration boundary

Stable Lurker may require configuration through mechanisms the OS provides.
Examples include approving macFUSE and choosing Reduced Security in macOS
Recovery, loading a packaged module, or adding a hook or module to
`mkinitcpio` and regenerating the initramfs. A distribution package can
build its matching module automatically.

A stable feature must not require users to fetch or apply a kernel patch,
build a custom kernel or manually compile a replacement kernel module.
This applies even to a published upstream patch. A patch already integrated
by the OS vendor is fine. If only an experimental system change provides a
capability, leave that feature unavailable on the affected stable OS.

LKL linked into a userspace helper runs inside that process. Lurker may
develop and ship its own changes to this embedded code without changing
the host kernel. The same functional, permission and data integrity checks
apply to patched and unmodified helpers. This permission does not activate
archived prototypes.
