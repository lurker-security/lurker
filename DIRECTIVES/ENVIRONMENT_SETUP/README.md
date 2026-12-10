# Development and test environment

The workstation edits the repository, dispatches jobs over SSH and collects results. Build and exercise Lurker on the selected native host. Each ordinary qualification round uses six Linux distributions, four BSDs and one arm64 Mac.

1. Prepare the [coordinator and common toolchains](COMMON.md).
2. Select the [host profile](HOSTS.md) for prerequisites, drivers and customizations.
3. Configure the [inventory and disposable resources](INVENTORY.md). Keep the populated site file outside Git.
4. Stage, package and install the exact checkout using the native guide below.
5. Verify the installed candidate using the [test suite](../TEST_SUITES/README.md).

Use the [host setup implementation plan](IMPLEMENTATION_PLAN.md) to build and qualify the SSH setup tool.
Use the [completion checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md) for the remaining host and package checks.
Use the [setup tool procedure](TOOL.md) to install it, prepare the private site file, run setup, and recover an interrupted operation.
See the [stock setup results](ACCEPTANCE.md) for verified image and setup receipts.

| Target | Packaging |
| --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Unix staging, DEB and release signing](packaging/unix-packaging.md) and [distribution packages](packaging/linux-native-packaging.md) |
| FreeBSD, NetBSD, OpenBSD, DragonFly BSD | [Unix staging](packaging/unix-packaging.md) and [BSD native packages](packaging/bsd-packaging.md) |
| macOS | [App bundle and DMG](packaging/macos-backends.md) |


For Cryptomator builds see [private runtime packaging](packaging/cryptomator.md).


Install the [single-file encryption tools](FILE_TOOLS.md) on each target.
