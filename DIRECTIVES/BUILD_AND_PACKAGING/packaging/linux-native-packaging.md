# Linux native packages

[Debian and Ubuntu packages](unix-packaging.md#debian-and-ubuntu-packages) and
portable archives use the same verified staging payload. Build the staging
archive on the intended distribution guest, then supply its SHA-256 and product
commit to the native wrapper.

## Private LUKS transport

A complete Linux package includes `libexec/lurker/backends/lurker-luks`
under the application prefix. Only the login account runs this worker.
It never needs a setuid bit, file capabilities or an elevated launcher.
The private transport has a separate release gate from system cryptsetup.

`tools/build/backends/build-linux-luks.py` checks pinned hashes, extracts
the signed cryptsetup 2.8.9 archive after gpgv verification, and applies
the pinned `lurker/native/linux/luks/cryptsetup.patch`. It runs upstream
known-answer checks and the storage and transport controls. Staging binds
the native inputs, patch, compiler options, private cryptsetup linkage,
dynamic dependencies, licensing and binary digest to the package. Keep
the GPL and LGPL notices and provide corresponding source with releases.
The manifest and provenance must agree before the installed tests run.
The LKL filesystem worker remains an independent host prerequisite.

The builder uses only the public key in `tools/build/backends/cryptsetup-release.gpg`.
Its fingerprint is `2A2918243FDE46648D0686F9D9B0577BD93E98FC`.
The binary keyring is the dearmored public export from
https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x2A2918243FDE46648D0686F9D9B0577BD93E98FC
with original armored SHA-256 `d501b5c07ed442995a19065690d8fdb9098204470fd4ad43bf34a029eeefe459`.
Verify the binary digest against the builder and the independent staging
pin. Require one valid signature from the pinned signer on the exact tar
before extraction. Review key changes and revocation status on updates.
Builds never refresh trust from a live keyserver.

## Fedora and openSUSE Leap

Install `rpm-build` on the build guest. As the login user, run:

```bash
python tools/build/packaging/build-linux-package.py \
  --archive target/packages/lurker-native/package.tar.gz \
  --sha256 FULL_ARCHIVE_SHA256 --source-commit FULL_SOURCE_SHA \
  --version 0.1.0 --output target/packages/lurker-0.1.0-1.x86_64.rpm
```

The wrapper chooses distribution-specific runtime dependency names. RPM
packaging preserves the private payload byte-for-byte and uses explicit
dependencies so its private libraries do not become public system providers.
The build receipt records the RPM's own digest. Use the native package manager
to verify and install the package.

On Fedora, install `libcurl-devel` for the CryFS build. Install `zlib-ng` from
the same source RPM build as `zlib-ng-compat`. Fedora puts the license notice in
`zlib-ng`. The stager verifies the source RPM, license identifier, and notice
ownership before it copies the file. The build records the notice path and digest.

Fedora puts the Go runtime notices in `/usr/share/licenses/golang`. Setup
checks that `golang` and the selected compiler's `golang-bin` package come
from the same source RPM. It verifies the notice digests against the installed
RPM and supplies that directory to the gocryptfs build. A complete Go SDK can
supply its own notices.

For the Fedora Cryptomator build, install `java-25-openjdk-jmods` from the
same source RPM as `java-25-openjdk-devel`. The `jlink` command uses these
module archives to build the private Java runtime.

The RPM includes public CLI and desktop entries and the private helper under
`/usr/lib/lurker`. Administrator authorization and FUSE device access follow
the host policy. Sign release packages through the distribution's normal
process before publishing them to a repository.

## Arch Linux

Use the native `makepkg` tooling on Arch. Run the same wrapper as the login
user and select a `.pkg.tar.zst` output:

```bash
python tools/build/packaging/build-linux-package.py \
  --archive target/packages/lurker-native/package.tar.gz \
  --sha256 FULL_ARCHIVE_SHA256 --source-commit FULL_SOURCE_SHA \
  --version 0.1.0 --output target/packages/lurker-0.1.0-1-x86_64.pkg.tar.zst
```

After verifying the emitted package digest, use `pacman -U` on the resulting
package to install it and resolve its Arch runtime dependencies. The wrapper
disables payload stripping and preserves the private engines and manifest.

## Gentoo Portage

Use the same wrapper on the Gentoo build guest. Select a dotted numeric
version and an output file ending in `.gentoo.tar.gz`:

```bash
python tools/build/packaging/build-linux-package.py \
  --archive target/packages/lurker-native/package.tar.gz \
  --sha256 FULL_ARCHIVE_SHA256 --source-commit FULL_SOURCE_SHA \
  --version 0.1.0 --output target/packages/lurker-0.1.0.gentoo.tar.gz
```

The bundle contains a local Portage repository and its sole distfile. Extract
the verified bundle under an administrator-controlled directory. Register its
`repository` directory as `lurker-local` in Portage's repository configuration,
with `gentoo` as its master. Copy the contents of its `distfiles` directory
into Portage's configured `DISTDIR`. Permit the emitted architecture keyword
for `app-crypt/lurker::lurker-local` in `package.accept_keywords`.

Run `emerge --ask app-crypt/lurker::lurker-local` to install the ebuild. It
uses the local payload and validates the included BLAKE2b and SHA-512
manifest. Portage can also create a native binary package through its
`buildpkg` workflow. Lurker's recipe requests the indicated X11 and Wayland
flags on `x11-libs/libxkbcommon` because the desktop includes both display
routes.

## Desktop integration

Every Linux package installs `io.lurker.desktop.desktop` under
`/usr/share/applications` and the circular badge under
`/usr/share/icons/hicolor`. The launcher basename, icon name, X11 window
class and Wayland application ID are all `io.lurker.desktop`. The window
also carries a straight-alpha 128px X11 icon. The compositor decides which
decorations to display.

The theme includes the [master and exports](../README.md#application-icons)
under `scalable/apps`, ten standard pixel sizes from 16 through 512, and
the 1024px image under `512x512@2/apps`. Track these exact files and leave
shared theme directories and caches to the desktop and package manager.
