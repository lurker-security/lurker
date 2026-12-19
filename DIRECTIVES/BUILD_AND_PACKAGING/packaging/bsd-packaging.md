# Native BSD packages

Build and stage the exact product commit on the target BSD using
`tools/build/packaging/build-unix.py`. Then wrap that archive
on the same guest, as the build user. The wrapper verifies the archive digest,
source commit, native audit, packaged payload bytes, links and file ownership.
It preserves the original staged manifest inside the native package.

```sh
python tools/build/packaging/build-bsd-package.py \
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
sudo policy and any native FUSE device access. FreeBSD PEFS requires the
`pefs-kmod` package matching the running kernel. The wrapper confirms that
the installed PEFS utility and matching module come from that package
and adds it as a dependency. Neither ships privately with Lurker.

FreeBSD Cryptomator packages declare the host FUSE3 library separately from the
private Java runtime, including the library loaded dynamically through Java FFM.
The package does not configure user mounts, load fusefs or grant device access.
Also check package origins during host maintenance: this project's local
`security/lurker` package differs from the repository's unrelated
`mail/lurker` package. Do not let an ordinary upgrade replace the test candidate
with that package; a scoped native package lock can protect the intended artifact.

For FreeBSD CryFS packaging, provide the license directory for each native package that supplies a linked or staged library. Use `pkg which -q` on the library path to identify the full package name and version. Supply that package's license files in `/usr/local/share/licenses/PACKAGE-VERSION/` from the native package or its matching source. If the package build reports a missing license, check the installed revision and its license directory before you repeat the build.

## NetBSD

`build-unix.py` runs the pinned NetBSD FUSE builder with `--private`.
Manual staging takes the resulting directory via `--netbsd-fuse`.
The pkgsrc package installs `libpuffs.so.2`, `librefuse.so.2`,
`libperfuse.so.0` and `perfused` under `/usr/pkg/libexec/lurker/netbsd`.
Only the affected children receive that loader path. The NTFS relay uses
its own socket pair and releases parent directories on close. Package
dependencies include `fuse-exfat`, `fuse-ntfs-3g` and `ntfsprogs`.
See [host settings](../../ENVIRONMENT_SETUP/native/netbsd/README.md).

The optional HAMMER2 builder is separate from the Lurker package.
It checks the exact supported GENERIC kernel and architecture, verifies
the NetBSD release source sets and upstream archive, then builds the
module and tools as an ordinary user in a temporary tree. It builds no
bootable kernel. Do not bypass the ABI check when the OS changes.
Verify [driver eligibility](../../SPECS/DEVELOPMENT.md#filesystem-sources)
and [clean installation](../../PLAN/OPTIONAL_STORAGE.md#filesystem-support)
before claiming support. When Lurker supplies this module, include its
sources and patches and [publish the matching package](../BUILD.md#experimental-filesystems-and-companion-packages)
with the release. Users install that package and load its module. They
need no kernel sources or compiler. Refresh the target and rebuild the
package when the supported ABI changes.

```sh
python3 tools/build/backends/build-netbsd-hammer2.py --output-dir /path/to/packages
```

## Other BSD engines

The BSD VeraCrypt build ships both the wxWidgets exception and its full
Library GPL text from the pinned wxWidgets archive. The backend manifest
records both SHA-256 digests, and Unix staging requires both entries.

The DragonFly BSD release includes LUKS1 and private tcplay VeraCrypt.
For a VeraCrypt-only development package, pass `--select veracrypt` to
`tools/build/packaging/build-unix.py`.
The corresponding artifact kind is `veracrypt-dragonfly`. Use
`tools/build/backends/build-dragonfly-tcplay.py --source-dir CACHE --output-dir OUTPUT` to
build it separately. Add `--offline` after populating the source cache. When
refreshing the DragonFly source pin, review `lurker/native/dragonflybsd/tcplay/lurker.patch`
and verify every source hash in `lurker/native/dragonflybsd/tcplay/sources.json` before rerunning
native qualification. The package includes the wrapper, provenance and notices.
At runtime it uses DragonFly's base libraries, vnode and device-mapper facilities,
`fstyp`, and the native HAMMER2 and FAT32 formatters. HAMMER2 mounts use the
native system call in local mode. FAT32 mounts use `mount_msdos`.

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

Use an authorized publisher package key with native `pkg_sign -s signify2`. Distribute its public key through an authenticated channel and enroll it under `/etc/signify/maintainer-pkg.pub` on the installation host. Install signed packages using default `pkg_add` enforcement. See the [release trust cases](../../TEST_SUITES/CAMPAIGNS.md) for acceptance.

## Desktop files

For desktop builds, staging reads the launcher and the [verified icon
family](../README.md#application-icons) at the selected source commit.
The stage manifest covers all 13 public files. NetBSD installs them under
`/usr/pkg/share`. FreeBSD, OpenBSD and DragonFly BSD use `/usr/local/share`.
The native packing lists own the exact launcher and icon files. Shared
`applications` and `icons/hicolor` directories remain in place on removal.
CLI-only builds omit desktop integration.
