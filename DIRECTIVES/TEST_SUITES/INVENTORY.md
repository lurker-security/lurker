# Host inventory and setup

Use TOML version 1.0 for site data. Keep the site file outside Git.
The SSH alias selects the account, port, and host key from the operator's SSH configuration.
The host ID selects the test cases. An alias can change without a change to the host ID.

## Site file

This example specifies a complete round. The aliases are examples.
The operator can use different paths on each host.

```toml
version = 1
output_root = "./target/test-rounds"
parallel_hosts = 2

[defaults]
source_root = "~/lurker-test/source"
cache_root = "~/lurker-test/cache"
work_root = "~/lurker-test/work"
result_root = "~/lurker-test/results"
build_jobs = 2

[hosts.archlinux]
ssh = "qa-arch"
[hosts.debian]
ssh = "qa-debian"
[hosts.ubuntu]
ssh = "qa-ubuntu"
[hosts.fedora]
ssh = "qa-fedora"
[hosts.opensuse]
ssh = "qa-suse"
[hosts.gentoo]
ssh = "qa-gentoo"
[hosts.freebsd]
ssh = "qa-freebsd"
[hosts.netbsd]
ssh = "qa-netbsd"
[hosts.openbsd]
ssh = "qa-openbsd"
[hosts.dragonflybsd]
ssh = "qa-dragonfly"
[hosts.macos]
ssh = "qa-mac"
source_root = "~/Developer/lurker-test/source"

[hosts.macos.tools]
uv = "/opt/homebrew/bin/uv"
cargo = "/opt/homebrew/opt/rustup/bin/cargo"
rustc = "/opt/homebrew/opt/rustup/bin/rustc"
go = "/opt/homebrew/bin/go"
```

| Field | Rule |
| --- | --- |
| `version`, `output_root`, `parallel_hosts` | Require version 1. Resolve the local output path from the site file. Accept 1 to 11 concurrent hosts. |
| `source_root`, `cache_root`, `work_root`, `result_root` | Require four distinct, disjoint directories on each host. Expand only a leading `~/` for the SSH account. Otherwise require absolute remote paths. |
| `build_jobs` | Require a positive integer. Use this limit for each native build. |
| `hosts.ID.ssh` | Require one SSH alias for each ID in the example. Reject options, whitespace, and duplicate aliases. |
| `tools` | Accept absolute paths for `git`, `python`, `uv`, `rustup`, `cargo`, `rustc`, `go`, `java`, `maven`, and `cmake`. Verify each configured path. |
| `reboot_guest` | Optional Boolean. Default to false. Permit true only for an assigned disposable Linux or BSD guest. |

Use host values in preference to defaults. Merge tool paths by tool name.
Reject unknown keys, missing hosts, invalid types, and unresolved paths before dispatch.
Never accept commands, credentials, test expectations, or case exclusions from the site file.

## Target profiles

| Host ID | Native identity | Setup tool | Candidate format |
| --- | --- | --- | --- |
| archlinux | Linux, arch, x86_64 | pacman | .pkg.tar.zst |
| debian | Linux, debian, x86_64 | apt | .deb |
| ubuntu | Linux, ubuntu, x86_64 | apt | .deb |
| fedora | Linux, fedora, x86_64 | dnf | .rpm |
| opensuse | Linux, opensuse-leap, x86_64 | zypper | .rpm |
| gentoo | Linux, gentoo, x86_64 | emerge | Portage repository and distfile |
| freebsd | FreeBSD, amd64 | pkg | .pkg |
| netbsd | NetBSD, amd64 | pkgin or pkg_add | .tgz |
| openbsd | OpenBSD, amd64 | pkg_add | .tgz |
| dragonflybsd | DragonFly, x86_64 | pkg | .pkg |
| macos | Darwin, arm64 | Homebrew as the login user | .app in .dmg |

Use the native kernel name and machine type. On Linux, also read `ID` from `os-release`.
Accept a machine name alias only if the target profile lists it.
Verify the native machine identity after login. Two aliases for one machine invalidate the inventory.
Use [the existing inventory](../../scripts/remote-test/hosts.json) for the project lab.

## Setup recipes

Supply one versioned setup recipe per target with the future runner.
Include the supported OS releases, package names, versions, repository snapshots, source digests, tool paths, and capability probes.
Include native compilers, Rust, Python, backend toolchains, packaging tools, and test dependencies.
Include the FUSE, formatter, display, and driver prerequisites for that profile.
Bind each recipe and its dependency lock to the suite revision.

1. Start with SSH, a POSIX shell, the native package manager, and passwordless sudo.
2. Test the SSH connection in batch mode with host key verification.
3. Verify that the remote login UID is nonzero.
4. Verify that `sudo -n id -u` returns zero.
5. Acquire the host lock before setup changes.
6. Install missing bootstrap tools with fixed package-manager arguments.
7. Resolve each configured tool path before a search of the profile's default paths.
8. Use the project's managed Python and Rust where available. Use the official BSD package exceptions.
9. Install missing dependencies from the locked recipe. Verify their versions and capabilities.
10. Record each change and its owner. Repeat setup to verify that it makes no further changes.

Keep build tools in the login account. Use verified administrator-owned programs for elevated operations.
An unavailable pinned package, unapproved Mac extension, or required reboot on the Mac blocks the affected cases.
Report the failed probe. Continue independent cases.
