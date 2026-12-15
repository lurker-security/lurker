# Build and packaging

Use the [Build command](BUILD.md#outcome) with the
[inventory](../ENVIRONMENT_SETUP/INVENTORY.md#site-file), a committed source revision and a
new output directory. The command checks each host, builds once and
publishes each [verified package](packaging/package-interface.md) as it
arrives. It does not install Lurker, start Setup or invoke QA.

Use `lurker-build collect` to recover an interrupted transfer. After you
correct a failure, [retry unfinished targets](BUILD.md#continue-an-incomplete-qualification).

Test Suites can use those packages or compatible packages from another producer.
See the [QA procedure](../TEST_SUITES/ROUND.md).

| Target | Packaging |
| --- | --- |
| Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo | [Unix staging, DEB and release signing](packaging/unix-packaging.md) and [distribution packages](packaging/linux-native-packaging.md) |
| FreeBSD, NetBSD, OpenBSD, DragonFly BSD | [Unix staging](packaging/unix-packaging.md) and [BSD native packages](packaging/bsd-packaging.md) |
| macOS | [App bundle and DMG](packaging/macos-backends.md) |

See the [private Cryptomator runtime](packaging/cryptomator.md) and
[FreeBSD and OpenBSD VeraCrypt builds](packaging/bsd-veracrypt.md) for backend requirements.

## Local development builds

Run these commands from the repository root on the target.
Use `cargo build --manifest-path lurker/Cargo.toml --locked --release -p lurker-cli` for the CLI.
Build `lurker-helper` and `lurker-desktop` together for the desktop.
Use the native packaging guides above for a full release with private engines.
Verify source and staging hashes with the Unix, BSD and DMG builders.

## Verification

- See [build checks](CHECKS.md) for capacity estimates, source checks, native audits and cleanup.
- Use [source validation](BUILD.md#run-source-checks-separately) for workspace and component tests.
- [Verify a saved operation](BUILD.md#verify-a-closed-operation-offline) to check the report, logs and package bytes.
- Follow the [package interface](packaging/package-interface.md) for target paths, the optional manifest and QA input checks.
