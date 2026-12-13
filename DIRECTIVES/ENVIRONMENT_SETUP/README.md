# Development and test environment

Use the [three independent tools](../TEST_SUITES/SCOPE.md#independent-tools).
All three must follow the [deterministic execution rules](COMMON.md#deterministic-execution).
Each command must finish unattended and publish its own report without an LLM or agent.

1. Prepare the [coordinator and common toolchains](COMMON.md).
2. Select the [host profile](HOSTS.md) for prerequisites, drivers and customizations.
3. Configure the [inventory and disposable resources](INVENTORY.md). Keep the populated site file outside Git.
4. Run Setup only when you want to prepare or verify a host. A readiness report ends that operation.

Use the [host setup implementation plan](IMPLEMENTATION_PLAN.md) to build and qualify the SSH setup tool.
See the [Test Suites checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md) for separate QA acceptance.
Use the [setup tool procedure](TOOL.md) to install it, prepare the private site file, run setup, and recover an interrupted operation.
See the [stock setup results](ACCEPTANCE.md) for verified image and setup receipts.

## Build and packaging

Follow the [Build and Packaging implementation plan](BUILD_IMPLEMENTATION_PLAN.md)
and the native guides below. The dedicated
`lurker-build` command is pending implementation. For each requested target,
a script checks build tools and packaging inputs, resolves the selected source,
builds once and verifies the package. Publish the [portable package files](packaging/package-interface.md),
build log, manifest and result for each target. Report a build failure here.
Never start Setup, install the resulting product or invoke QA as part of Build.

Test Suites can use those packages or compatible packages from another producer.
See the [QA procedure](../TEST_SUITES/ROUND.md).

| Target | Packaging |
| --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Unix staging, DEB and release signing](packaging/unix-packaging.md) and [distribution packages](packaging/linux-native-packaging.md) |
| FreeBSD, NetBSD, OpenBSD, DragonFly BSD | [Unix staging](packaging/unix-packaging.md) and [BSD native packages](packaging/bsd-packaging.md) |
| macOS | [App bundle and DMG](packaging/macos-backends.md) |


For Cryptomator builds see [private runtime packaging](packaging/cryptomator.md).


Install the [single-file encryption tools](FILE_TOOLS.md) on each target.
