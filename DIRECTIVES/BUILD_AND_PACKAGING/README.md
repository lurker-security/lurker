# Build and packaging

Open the [command center](COMMAND_CENTER.md) to manage SSH hosts, launch one
or more jobs, and inspect or control them from the CLI, terminal or browser.
The [operator guide](../../tools/lurker-build/README.md) includes setup and examples.

Use the [Build command](BUILD.md#outcome) with the
[inventory](../ENVIRONMENT_SETUP/INVENTORY.md#site-file), a committed source revision and a
new output directory. The command checks each host, builds once and
publishes each [verified package](packaging/package-interface.md) as it
arrives. It does not install Lurker, start Setup or invoke QA.

Use `./tools/lurker-build/lurker_build.py collect` to recover an interrupted transfer. After you
correct a failure, [retry unfinished targets](BUILD.md#continue-an-incomplete-qualification).

[QA](../TEST_SUITES/ROUND.md) selects packages by Build ID. Publish
binaries by OS release and architecture on GitHub Releases.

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
- See [console output and logs](../ENVIRONMENT_SETUP/OUTPUT.md) for terminal progress, host logs and the final summary.
- Use [source validation](BUILD.md#run-source-checks-separately) for workspace and component tests.
- [Verify a saved operation](BUILD.md#verify-a-closed-operation-offline) to check the report, logs and package bytes.
- Follow the [package interface](packaging/package-interface.md) for target paths, the release manifest and QA input checks.

## Application icons

Edit only `assets/branding/lurker.svg` for application artwork. The sidebar
uses `lurker-fish-shield.svg` separately. The adjacent full-size PNGs are
previews. Builds use the master and its checked-in exports in
`assets/branding/generated/`.

Run `python tools/lurker-build/src/packaging/desktop_icons.py --generate` from the
repository root after changing the master. Commit the SVG, the eleven PNGs
and their SHA-256 manifest together. Run the same command with `--check`
to compare all rendered bytes. Both operations use `rsvg-convert`.
Run without arguments to verify the master, dimensions and hashes without
installing a renderer.
