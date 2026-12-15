# Private BSD VeraCrypt build

`python tools/lurker-lab/scripts/backends/build-bsd-backends.py` runs natively as a normal user on amd64
FreeBSD 14+ or OpenBSD 7.8+. It builds pinned upstream VeraCrypt and a static
wxWidgets **base** library, then stages `lurker-veracrypt-bsd`, private shared
libraries, notices and `bsd-veracrypt-source.json` in `lurker/target/release/backends`.
It never installs packages, loads kernel modules, elevates or tests storage.

The current source pin is official VeraCrypt 1.26.31 (`7afc449f2bc6`). Its Unix
fixes cover inherited service channels/files/devices, subprocess hangs and
mount-point ownership/validation. The reviewed BSD patches still apply without
changing encryption profiles. Engine source caches are revision-specific; an
older static wx cache is reused only when its artifact hashes, compiler/OS/wx
configuration and verified upstream build recipe still match. Its build prefix
stays in place through `WX_BUILD_DIR`.

On OpenBSD, configure the static wxWidgets base library with
`--disable-secretstore`. Headless VeraCrypt uses its explicit credential
input. The desktop secret service would add libsecret, GLib, and libffi to the
runtime and fail the native package check. The configure flag is part of the
wx build record, so the older wx build cannot satisfy this recipe.

Build prerequisites are a native C/C++ compiler, GNU make, Python 3.11+, yasm,
pkg-config, readelf/ldd/strip, FUSE2 headers and PC/SC headers. FreeBSD package
names are `gmake yasm pkgconf fusefs-libs pcsc-lite libiconv`; OpenBSD has FUSE
in base and offers `gmake yasm pcsc-lite`. Source archives and original source
inputs are checked against pinned SHA-256 values before cache reuse. Use
`--offline` after archives have been cached; build logs stay beside the output.
The reviewed BSD-only `auxiliary-path.patch` adds the private auxiliary mount
directory to verbose volume metadata and uses a fresh native CSPRNG 128-bit
nonce in each BSD auxiliary mount pathname. Atomic root-private directory creation
under fixed `/tmp` never reuses or removes a collision. Recovery proof v2 combines
that generation name with source/vnode identity, native mount fsid and owner UID0;
OpenBSD can recycle fsid and vnode numbers immediately. A present device with the
saved auxiliary generation absent is rejected. Legacy numeric helpers/proof v1
cannot establish the new recovery contract. No encryption or format primitive
is changed. The shared `lurker/native/shared/veracrypt/utf8-console.patch`
fixes libc++ wide-stream listing output on BSD/macOS so a Unicode path cannot
truncate the identity record.

OpenBSD also applies `openbsd-vnd-io.patch`. The vnode disk retains the root
credentials that opened the backing image, while subsequent FUSE requests can
carry the application process's identity. The engine accepts those reads and
writes only on the kernel handle returned by an authorized open of the private
image. Directory traversal, opening the image and control-file operations keep
their existing checks. OpenBSD enforces permissions on the root-owned auxiliary
directory and image. The build and package manifests require the patch digest
for OpenBSD.

The OpenBSD vnode device requests synchronous backing writes, but its FUSE
write messages do not carry that request. Each authorized data-node write now
syncs the encrypted backing file before replying. The explicit FUSE fsync
callback also syncs that file under the existing data-node access check.
This preserves the vnode device's write ordering through the private engine.
The outer filesystem and storage device still determine media durability.

On OpenBSD, `openbsd-ffs-shutdown.patch` extends the engine's existing
shutdown handler to recognize Lurker's FFS partition. It checks the
kernel vnode backing identity against the private auxiliary image, then
unmounts the corresponding FFS before detaching the vnode and FUSE mount.
The unmount refuses a busy filesystem.

The staged executable uses upstream's text/stdin interface. It is intended for
Lurker's trusted, administrator-controlled private backend directory; a normal
user's build output must never be automatically elevated. FreeBSD private
libraries use `$ORIGIN/lib`; OpenBSD runtime libraries must come from base.
Before any backend execution, including version discovery, Lurker verifies the
bounded manifest, executable and private-library hashes, complete library names,
and administrator ownership of every companion path. Symlinks and writable or
unlisted loader files fail closed. Development installations must retain the
complete producer layout, including `bsd-veracrypt-source.json` and `licenses`;
copying only the executable and `lib` is insufficient. Installed packages use
`share/lurker/provenance/veracrypt-bsd/bsd-veracrypt-source.json` and
`share/lurker/licenses/veracrypt-bsd`, as emitted by `tools/lurker-lab/scripts/packaging/stage-unix.py`.
No separately installed VeraCrypt is required. Native FUSE/kernel availability
and authorization remain host prerequisites. Smartcard/PKCS#11 integration is
outside Lurker's selected credential interface.
