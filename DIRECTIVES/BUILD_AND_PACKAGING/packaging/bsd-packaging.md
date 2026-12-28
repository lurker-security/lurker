# Native BSD packages

Build and stage the exact product commit on the target BSD using
`tools/lurker-build/src/packaging/build-unix.py`. Then wrap that archive
on the same guest, as the build user. The wrapper verifies the archive digest,
source commit, native audit, packaged payload bytes, links and file ownership.
It preserves the original staged manifest inside the native package.

```sh
python tools/lurker-build/src/packaging/build-bsd-package.py \
  --archive /absolute/stage/package.tar.gz \
  --sha256 FULL_STAGED_ARCHIVE_SHA256 --commit FULL_SOURCE_COMMIT \
  --version 0.1.0 --output /absolute/output/lurker-0.1.0.pkg
```

On NetBSD and OpenBSD, use `lurker-0.1.0.tgz` for the output name. The
wrapper's JSON receipt identifies the product source, archive,
package and wrapper digests, package ABI, selected backends and desktop payload.
An output path already in use is refused.

| Target | Native tool | Install prefix |
| --- | --- | --- |
| FreeBSD | `pkg create` | `/usr/local` |
| DragonFly BSD | `pkg create` | `/usr/local` |
| NetBSD | `pkg_create` | `/usr/pkg` |
| OpenBSD | `pkg_create` | `/usr/local` |

Stage with the backends for the target. A CLI-only stage produces a CLI-only
package. Desktop packages need the native X11 libraries, xkbcommon and sudo.
Use the distribution's X11 sets on NetBSD and OpenBSD. The package installs
the private helper alongside the desktop binary. Administrators supply the
sudo policy and any native FUSE device access.

On **FreeBSD**, Lurker wraps PEFS. Declare `pefs-kmod` as a native dependency.

FreeBSD Cryptomator packages declare the host FUSE3 library separately from the
private Java runtime, including the library loaded dynamically through Java FFM.
The package does not configure user mounts, load fusefs or grant device access.
The FreeBSD package origin is `security/lurker`. The `mail/lurker` package
is unrelated.

FreeBSD builds the unmodified CryFS source with
`BOOST_THREAD_DONT_PROVIDE_THREAD_DESTRUCTOR_CALLS_TERMINATE_IF_JOINABLE`.
FUSE 2 starts a mount child even in foreground mode. CryFS restarts its
cache threads in that child. The option lets Boost detach those threads
when the child exits. Otherwise, the child can abort and FUSE can close
the connection to a mount that the kernel still lists.

For FreeBSD CryFS packaging, provide the license directory for each native package that supplies a linked or staged library. Use `pkg which -q` on the library path to identify the full package name and version. Supply that package's license files in `/usr/local/share/licenses/PACKAGE-VERSION/` from the native package or its matching source. If the package build reports a missing license, check the installed revision and its license directory before you repeat the build.

## CryFS rename qualification

On FreeBSD or NetBSD, use the normal CryFS build prerequisites plus
GoogleTest and GoogleMock. Run as the build user with a fresh output path.

```sh
python tools/lurker-build/src/standalone/cryfs/qualify-rename.py --output /absolute/private/rename
```

The baseline adds tests to the target's normal source. The candidate also
applies the [open-file backport](../../../lurker/native/folder/cryfs/README.md#open-files-moved-between-directories).
Each directory retains the source, build log, binaries, license inventory,
patches, `cryfs.json`, `tests.log` and `tests.json`. Staging and native
package admission reject the `qualification_only` marker even if the
patch list is empty. Release patch lists and FreeBSD F03 stay unchanged.

The in-memory tests compare held and newly opened descriptors, reads,
writes, truncation, sync, repeated moves, replacement and reopen. Require
same-directory and closed-file controls to pass. Removing the old directory
must finish within ten seconds before touching or closing the moved file.
Any remaining candidate failure, skipped test or timeout blocks adoption.
Before release, repeat native V02 on both targets and keep worker-loss
checks independent. In-memory tests cannot qualify a FUSE mount.

## NetBSD

`build-unix.py` runs the NetBSD FUSE builder with `--private`.
Manual staging takes the resulting directory via `--netbsd-fuse`.
The pkgsrc package installs `libpuffs.so.2`, `librefuse.so.2`,
`libperfuse.so.0` and `perfused` under `/usr/pkg/libexec/lurker/netbsd`.
Only the affected children receive that loader path. The NTFS relay uses
its own socket pair and releases parent directories on close. Package
dependencies include `fuse-exfat`, `fuse-ntfs-3g` and `ntfsprogs`.
See [host settings](../../ENVIRONMENT_SETUP/native/netbsd/README.md).

Base ReFUSE omits the puffs node sync callback. Build applies
[the CryFS adapter](../../../lurker/native/netbsd/cryfs-sync.patch)
after the access patch and verifies both sets of output hashes. The
[callback control](../../../lurker/native/netbsd/cryfs-sync-control.c)
runs without mounting anything. It checks file and directory dispatch,
access, shared handles, error returns and exFAT isolation. Staging requires
the sync marker, patch and final source hashes. The diagnostic LKL build
uses its own bridge.

The optional HAMMER2 builder verifies the target GENERIC kernel ABI,
architecture, NetBSD source sets and upstream archive. Build the module
and tools as an ordinary user. Ship the [package and source](../BUILD.md#select-release-inputs)
with the release.

```sh
python3 tools/lurker-build/src/backends/build-netbsd-hammer2.py --output-dir /path/to/packages
```

## Other BSD engines

FreeBSD and OpenBSD VeraCrypt builds ship the wxWidgets exception and full
Library GPL text from the selected wxWidgets archive. The backend manifest
records both SHA-256 digests, and Unix staging requires both entries.

DragonFly BSD supplies `cryptsetup` for LUKS1 and `tcplay` for VeraCrypt.
Skip private VeraCrypt builds and staging on this target. Use native vnodes,
the device mapper, `fstyp` and the HAMMER2 and FAT32 formatters.
Mount HAMMER2 in local mode and FAT32 with `mount_msdos`.

Use `pkg add` and `pkg delete` on FreeBSD and DragonFly. Use `pkg_add` and
`pkg_delete` on NetBSD and OpenBSD. OpenBSD's distribution policy requires a
trusted source or signed packages for normal distribution. Use `-Dunsigned`
only for a locally built artifact with verified provenance in a disposable
test. The wrapper creates artifacts and declares dependencies without
installing them or changing administrator policy.

OpenBSD records the base-system loader at `/usr/libexec/ld.so` as an external
dependency. Verify that exact canonical file on the native host. Check root
ownership, write permissions, and the recorded SHA-256 digest before packaging.

Saved-package tests support the default OpenBSD `library_aslr` setting.
The test tool records the live hashes of the loader, libc, and libcrypto when
the package uses them. For the named base-system files that OpenBSD relinks at
boot, it also records the hashes of their original object archives under
`/usr/share/relink`. The administrator probe verifies the canonical runtime
paths, native ELF type and architecture, and the matching archive hashes.
Archive ownership and file checks also apply. Other runtime files and package
tools must still match their recorded hashes. An older candidate with no
relink input record still requires an exact runtime hash match.

OpenBSD package QA installs into the host prefix and updates the native
database at `/var/db/pkg`. The transaction uses a private local candidate
and temporary directory. It does not use `pkg_add -B`. Verify the initial
installation and restore its state after testing. Keep the local candidate
transaction separate from the release signature checks.

See the [FreeBSD and OpenBSD VeraCrypt build](bsd-veracrypt.md) for native compiler inputs, patches and private dependencies.

## OpenBSD package signing

Use an authorized publisher package key with native `pkg_sign -s signify2`. Distribute its public key through an authenticated channel and enroll it under `/etc/signify/maintainer-pkg.pub` on the installation host. Install signed packages using default `pkg_add` enforcement. Verify that the installer accepts a package signed by the enrolled key and rejects a modified copy.

## Desktop files

For desktop builds, staging reads the launcher and the [verified icon
family](../README.md#application-icons) at the selected source commit.
The stage manifest covers all 13 public files. NetBSD installs them under
`/usr/pkg/share`. FreeBSD, OpenBSD and DragonFly BSD use `/usr/local/share`.
The native packing lists own the exact launcher and icon files. Shared
`applications` and `icons/hicolor` directories remain in place on removal.
CLI-only builds omit desktop integration.
