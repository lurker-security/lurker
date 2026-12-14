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

Use the [Build command](BUILD_IMPLEMENTATION_PLAN.md#outcome) with the
[inventory](INVENTORY.md#site-file), a committed source revision and a
new output directory. The command checks each host, builds once and
publishes each [verified package](packaging/package-interface.md) as it
arrives. It does not install Lurker, start Setup or invoke QA.

Use `lurker-build collect` to recover an interrupted transfer. After you
correct a failure, [retry unfinished targets](BUILD_IMPLEMENTATION_PLAN.md#continue-an-incomplete-qualification).
Keep the original packages and operation records for verification.

Test Suites can use those packages or compatible packages from another producer.
See the [QA procedure](../TEST_SUITES/ROUND.md).

| Target | Packaging |
| --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Unix staging, DEB and release signing](packaging/unix-packaging.md) and [distribution packages](packaging/linux-native-packaging.md) |
| FreeBSD, NetBSD, OpenBSD, DragonFly BSD | [Unix staging](packaging/unix-packaging.md) and [BSD native packages](packaging/bsd-packaging.md) |
| macOS | [App bundle and DMG](packaging/macos-backends.md) |


For Cryptomator builds see [private runtime packaging](packaging/cryptomator.md).


Install the [single-file encryption tools](FILE_TOOLS.md) on each target.
