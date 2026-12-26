# Unix staging and package inputs

The installed core creates its [runtime and session directories](../../SPECS/ARCHITECTURE.md#sessions)
on first use. Omit runtime startup scripts, tmpfiles rules and runtime
installation hooks. The OS handles shutdown.

From a clean checkout at an exact commit, `tools/build/src/packaging/build-unix.py` builds both
products, builds missing private engines, and stages the applicable locked scope:

```bash
python tools/build/src/packaging/build-unix.py --source-commit "$(git rev-parse HEAD)" \
  --java-home "$JAVA_HOME" --output target/packages/lurker-native
```

Run as the login user with the intended toolchains already selected. Linux needs
the JDK/Maven for its private Cryptomator runtime. FreeBSD builds selecting
Cryptomator also need a native JDK 25+ and Maven when building that image;
supplying an already verified image avoids those build prerequisites.
The builder never installs prerequisites or runs storage tests. `--cli-only`
explicitly requests a CLI-only development artifact. `--select BACKEND` limits a
development build. Without an explicit selection the standalone builder
uses the [stager's allowed set](../../../tools/build/src/packaging/stage-unix.py)
for the target.

Pass existing engine outputs with repeated `--backend KIND=DIRECTORY` to reuse
verified native builds, for example `--backend veracrypt-userspace=/path/to/output`.
The stager verifies sources and patches against the [release inputs](../BUILD.md#select-release-inputs)
and checks notices, file hashes and native dependencies. Each engine uses
its own input hashes so unrelated Rust changes can reuse native objects.
Rust has its own reusable cache, or respects
an explicit `CARGO_TARGET_DIR`. Each platform cache uses `build.lock/`.
The default cache root for direct builds is
`/srv/build/lurker/workspace/cache/lurker/build-unix/`. Managed builds
use `workspace/cache/product-builds/`. Keep the tree until the build
releases the lock. Check the recorded owner before removing a stale lock.

Each invocation writes stage logs and `result.json` under
`run-<UTC>-<pid>/` beside the requested output. The console shows stage
exits and result locations.
`--cache-root`, `--jobs` and `--stage-timeout` bound build resources. The remote
runner can supply `--source-manifest` for its verified deployed Git archive.
Successful packaging is build evidence; native lifecycle qualification remains
a separate required step.

See [Linux native packages](linux-native-packaging.md) for the distribution
wrappers and installed-artifact results.

The BSD package managers use native package formats. See
[native BSD packages](bsd-packaging.md) for the verified archive wrapper,
dependency declarations and installer commands.

## Debian and Ubuntu packages

Build the full Linux staging archive on the intended Debian or Ubuntu guest.
Then run the native wrapper as the login user, supplying the archive checksum
from the build receipt:

```bash
python tools/build/src/packaging/build-linux-package.py \
  --archive target/packages/lurker-native/package.tar.gz \
  --sha256 FULL_ARCHIVE_SHA256 --source-commit FULL_SOURCE_SHA \
  --version 0.1.0 --output target/packages/lurker_0.1.0_amd64.deb
```

The wrapper requires `dpkg-deb`, checks every staged file and relative
symlink, and reports the native artifact digest. Install the resulting package
using `apt install ./lurker_0.1.0_amd64.deb` on a supported guest. The two public
programs have `/usr/bin` entry points and the desktop menu has a Lurker
launcher. The helper, engines and license inventory live under
`/usr/lib/lurker`. All installed payload bytes come from the supplied staging
archive. The archive remains a separate distribution format.

The package declares kernel-tool, FUSE 2/3, native display and Fontconfig
dependencies for current Debian and Ubuntu releases. Mount authorization and
the kernel's device support depend on the host. Installation neither grants
passwordless elevation nor loads kernel modules.

## Filesystem components

Ship the [Linux `lurker-fs` helper](../../ENVIRONMENT_SETUP/native/linux-userspace/HOST_FILESYSTEM.md)
and [FreeBSD guardian](../../ENVIRONMENT_SETUP/native/freebsd/lkl/README.md)
with their respective releases. Build each separately from the private
encryption engine. Verify installed paths and libraries. Linux requires
protocol 5 and the system `fusermount3`. Stage the [NetBSD providers](bsd-packaging.md#netbsd)
privately.

## Portable Unix archives

`tools/build/src/packaging/stage-unix.py` stages Linux, FreeBSD, DragonFly BSD, NetBSD and OpenBSD artifacts. It does not build, install, elevate, run a payload, qualify encryption operations or change host permissions. macOS uses `tools/build/src/packaging/build-macos-dmg.py` instead.

The package layout is:

```text
bin/lurker
bin/lurker-helper
bin/lurker-desktop                         # only with --desktop
libexec/lurker/backends/lurker-veracrypt-create
libexec/lurker/backends/lurker-veracrypt
libexec/lurker/backends/lurker-veracrypt-bsd   # FreeBSD and OpenBSD
libexec/lurker/backends/gocryptfs
libexec/lurker/backends/cryfs
libexec/lurker/backends/cryptomator/        # launcher, private runtime, modules, sources/notices
libexec/lurker/filesystems/lurker-fs        # Linux
libexec/lurker/filesystems/lklfuse-host-guardian   # FreeBSD
share/lurker/sources/                      # filesystem sources, patches and build inputs
share/lurker/licenses/
share/lurker/provenance/
share/lurker/manifest.json
```

Ship the selected backends for the target. LUKS, GELI, CGD, softraid, PEFS
and DragonFly BSD's `tcplay` are host dependencies. Supply private runtimes
for the [bundled engines](../../SPECS/CATALOGS/PLATFORMS.md#request-routing).
Missing required tools, runtimes, notices, provenance or shared libraries
block packaging. Runtime qualification is separate.

For [Linux LUKS](../../SPECS/DEVELOPMENT.md#linux-luks), leave the
`cryptsetup` executable to the distribution. Only the unprivileged
`lurker-luks` worker links the private patched library. Full Linux packages
include this worker. A privileged-only stage needs no private LUKS artifact.

Record the FUSE requirements per backend. On Linux, CryFS needs FUSE 2
(`libfuse.so.2` and `fusermount`). Cryptomator and unprivileged VeraCrypt
need FUSE 3 and `fusermount3`. gocryptfs accepts either Linux mount helper
and uses `mount_fusefs` on FreeBSD.

The Linux desktop requires a working X11 or Wayland session and at least one
readable font indexed by Fontconfig. The package embeds its UI fonts, and the
renderer also initializes Fontconfig's system collection. On minimal guests,
install a distro font package or configure Fontconfig to expose an existing
font. This requirement is recorded in `desktop_runtime.system_fonts` in
`manifest.json` and applies only to the desktop.

For FreeBSD mount authorization and FUSE configuration, see [host setup](../../ENVIRONMENT_SETUP/HOSTS.md).

Build the Rust products in a clean checkout at one exact commit, then record their identities. Use the user's managed toolchains. `--source-commit` requires the full 40-character SHA. A deployed Git archive uses its verified `--source-manifest source-manifest.json` instead of Git metadata. Build outputs should be outside the immutable deployed source tree.

```bash
cargo build --manifest-path lurker/Cargo.toml --locked --release -p lurker-cli -p lurker-helper
python tools/build/src/packaging/stage-unix.py record --kind binaries \
  --directory lurker/target/release --source-commit "$COMMIT" \
  --output lurker/target/rust-binaries.json
```

Record mode is a build-caller attestation linking hashes to the verified clean source tree; it cannot retrospectively prove how an arbitrary supplied binary was compiled. The release build runner must record immediately after its successful build. The stager verifies this identity and all native builder metadata, and records the final payload digests.

Backend build entry points (no installation):

- Linux LUKS uses `tools/build/src/backends/build-linux-luks.py` for the unprivileged file worker.
- Linux VeraCrypt uses `tools/build/src/backends/build-linux-userspace.py` for private crypto and the creator. Use `--only-creator` for the creator alone.
- gocryptfs and stable CryFS: `tools/build/src/backends/build-folder-backends.py`.
- Cryptomator and reduced private JRE: `tools/build/src/backends/build-cryptomator.py`.
- FreeBSD and OpenBSD VeraCrypt: `tools/build/src/backends/build-bsd-backends.py` produces `lurker-veracrypt-bsd`, private `lib/`, notices and `bsd-veracrypt-source.json`.

The Linux Cryptomator build uses `patch` and the JDK's `javac` and `jar` tools
to compile the private CryptoFS and FUSE adapter patches from the Maven sources
listed in the lockfile. The component includes the patched sources and records their
JAR digests and runtime bridge check. Unix staging verifies the actual Maven
modules against the dependency lock and binds the patch inputs and outputs to
the verified Lurker source.

Repeat `--backend KIND=DIRECTORY` for each artifact. Supported kinds are
`luks-userspace`, `veracrypt-create`, `veracrypt-userspace`, `veracrypt-bsd`,
`gocryptfs`, `cryfs` and `cryptomator`. The VeraCrypt userspace payload includes
its creator. Supply the creator only once. Folder builder aggregate directories
are accepted. Only the named executable, its manifest and its notices are copied.
Full userspace/BSD VeraCrypt and Cryptomator preserve nested assets and internal
relative symlinks.

The creator's `creator-source.json` records the binary, revision and patch.
Check `gocryptfs.json` and `cryfs.json` against the selected revision, platform,
executable checksum and target patches. FreeBSD CryFS uses unmodified
upstream source. Unpatched engines may omit an empty patch map.

Cryptomator's `manifest.json` ties its runtime and modules to the dependency
lock. Compare the packaged `Main.java`, module descriptor and Maven project
with the selected product commit. Rebuild the Java image when its inputs change.

For Linux userspace VeraCrypt, record the output hashes separately from
the sources in `sources.json`.

```bash
python tools/build/src/packaging/stage-unix.py record --kind veracrypt-userspace \
  --directory lurker/target/release/userspace --source-commit "$COMMIT" \
  --output lurker/target/release/userspace/artifact-manifest.json
```

On FreeBSD and OpenBSD, VeraCrypt uses its builder's `bsd-veracrypt-source.json`, which binds the selected upstream archives, native platform, executable and private-library hashes. The stager preserves `lib/` beside `lurker-veracrypt-bsd`, copies notices/provenance, and leaves build logs and unrelated aggregate-directory executables out. Native helper protocol and actual operations need separate qualification.

A Linux example stages the privileged VeraCrypt route and native LUKS support:

```bash
mkdir -p -m 700 target/packages
python tools/build/src/packaging/stage-unix.py stage --binaries lurker/target/release \
  --binary-manifest lurker/target/rust-binaries.json --source-commit "$COMMIT" \
  --select luks --select veracrypt \
  --backend veracrypt-create=lurker/target/release/userspace \
  --output target/packages/lurker-linux
```

The output parent must belong to the caller and have no group/world write permission. Existing output files, directories (including empty ones), and symlinks are never replaced. The tool constructs a completed private backing tree adjacent to the requested output, then publishes the **output prefix as one atomic symlink**. Keep its adjacent hidden backing directory. `PREFIX/package.tar.gz` contains ordinary `lurker/bin`, `lurker/libexec` and `lurker/share` directories, without the archive itself; extract this archive for an actual root-owned installation. Archive owners are normalized to uid/gid 0. `PREFIX/package.sha256` and the final JSON stdout record bind the archive bytes. A failed staging operation removes only its own unfinished backing tree.

All input roots must be real directories. External, broken or looping source symlinks, traversal paths, special files, setuid/setgid payloads and colliding destinations are rejected. Internal JRE/library symlinks are retained with relative targets. Elevated operations must still canonicalize and validate the installed executable and ancestor ownership; a user-owned staging prefix does not become trusted for elevation merely because the stager created it.

Dependency audit uses the native `readelf`/`llvm-readelf` metadata reader, never `ldd` or an executable's version flag. It checks native ELF machine type, interpreter, RPATH/RUNPATH and recursively resolves linked libraries. Current-architecture ELF resources embedded in JARs are included. Missing libraries and developer/relative library search paths fail. Supplied private libraries remain private; host dependencies are explicitly recorded with resolved paths and hashes. The generated manifest deliberately says `self_contained: false`: packaging cannot supply kernel crypto, mount authorization, FUSE devices or PEFS kernel modules. The private JRE has one explicit loader qualification: its Java launcher/JLI loads `runtime/lib/server/libjvm.so` before the known java.base libraries (`libjava`, `libzip`, `libnet`, `libverify`, `libjimage`) need that SONAME. This relationship is accepted only with the verified Cryptomator manifest, native launcher/JLI/JVM, `-server KNOWN` configuration and matching JVM SONAME. Such edges are labeled `preloaded-by-private-java-launcher`; no arbitrary whole-prefix library search is allowed. Native packaged Java/Cryptomator tests must qualify the loader behavior. Metadata inspection does not prove every other `dlopen` path, plugin, kernel feature or mount permission; native packaged-artifact tests remain required.

Manifest references to bundled libraries are relative to the payload root.
A reference can retain an internal parent component from an `$ORIGIN/..` loader path, such as `runtime/bin/../lib/libjli.so`.
Resolve directory symlinks before parent components. Require an existing regular file inside the payload and its declared digest.
Reject an escape, a missing component, a loop, or traversal through a regular file.
These manifest references do not permit developer or relative ELF library search paths.

## Vendored Rust source archive

The native Unix builder collects the Rust dependency inventory from the
Cargo build log for the packaged products. It ships the inventory under
`share/lurker/licenses/rust/`, with license declarations and the notice
files found in each checksum-verified crate. The binary provenance binds
the inventory and individual files to the build. Build-time crates are
included. For a manually staged Cargo build, pass its JSON build log to
`stage-unix.py record --kind binaries --cargo-log` and keep the resulting
`rust-notices/` directory next to the binary manifest. Use Cargo's
`--message-format=json-render-diagnostics` when making that log.
The Linux and BSD native package builders require this catalog. They verify
the notice files and packaged Rust binaries against the build provenance
before wrapping the staged archive.

## Release maintenance and signatures

Identify shipped dependencies from `share/lurker/manifest.json` and the
adjacent provenance and license files. Include the build JDK distribution
and version in the private runtime manifest.

When updating a bundled component, review its dependencies, patches and
notices. Update the [release inputs](../BUILD.md#select-release-inputs),
rebuild affected packages and run the relevant lifecycle and fault checks.
Supply corresponding source, patches, build inputs and required notices.

After applying any package-manager or repository signatures, place the
final native packages, portable archives and corresponding-source archives
in one release directory. Assemble `SHA256SUMS` from the reviewed artifact
digests. Use one lowercase SHA-256 digest, two spaces and a filename per
line. Filenames use ASCII letters, digits, dots, underscores, plus signs
and hyphens. Use the complete fingerprint of the publisher's actual signing
key or subkey.

```sh
python3 tools/qa/cases/release-signatures.py sign /path/to/release \
    --signer "$RELEASE_SIGNING_SUBKEY_FINGERPRINT"
```

The signing command checks each artifact against the approved inventory
before publishing `SHA256SUMS.sig`. Prepare replacements in a fresh release
directory. `gpg` uses the signing host's existing key store and agent.

Verify using a current publisher keyring and signing fingerprint acquired
through an independent trusted channel. The verifier authenticates the exact
inventory before checking the downloaded contents. With no `--artifact`
arguments it checks every listed file. Native package-manager verification
also follows each distribution's trust rules. Keep the verification keyring
current because GnuPG's `gpgv` trusts the keyring for key status.

```sh
python3 tools/qa/cases/release-signatures.py verify /path/to/downloads \
    --signer "$RELEASE_SIGNING_SUBKEY_FINGERPRINT" \
    --keyring /path/to/trusted-publisher.gpg --artifact lurker_0.1.0_amd64.deb
```
