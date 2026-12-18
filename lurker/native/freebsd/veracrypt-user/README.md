# FreeBSD VeraCrypt file transport controls

This independent development build exercises the pinned VeraCrypt sector
engine on disposable files. It has no product route, installation step,
mount command or elevated entry point. Do not package the control executable.

## Build and run

Use the native amd64 FreeBSD build dependencies from
[the BSD build guide](../../../../DIRECTIVES/BUILD_AND_PACKAGING/packaging/bsd-veracrypt.md).
Run as a normal login in a fresh private directory (mode 0700). Use the same
VeraCrypt archive as the BSD package builder. The script checks its SHA-256,
applies the pinned patch and builds only the upstream Platform and Volume
libraries. It prints a new private build directory on the last line.

```sh
sh "$control_sources/build-control.sh" "$veracrypt_archive"
```

From that build directory, pipe an **authorized disposable** 4 MiB test
image followed directly by the generated credential bytes to
`python3 "$control_sources/check-control.py" password` or
`python3 "$control_sources/check-control.py" keyfile`. Use a stock upstream
normal volume with no filesystem, full initialization, SHA-512, PIM 0 and
AES, Serpent or Twofish. Passwords use raw UTF-8 bytes without a terminating
newline. Binary keyfiles may include NULs and use up to 1 MiB. Never pass
credentials on the command line.

The Python harness creates an unlinked 0600 copy per case. The C++ control
accepts only unlinked copies on descriptor 3 and credential pipes on stdin.
It checks both headers and their active XTS keys before touching the payload.
The harness checks lock-budget refusal before credential input, competing
locks, wrong credentials, damage to either header, sticky sync failure,
aligned and partial writes at three locations,
unchanged headers and a fresh process reopening the modified bytes.

The control dispatches through the installed FUSE 2 stacking API on a
descriptorless channel. The callbacks provide a single fixed-size
`/volume` file with direct I/O and one active handle. The control supplies
synthetic request identities to check denied opens, stale handles, bounds,
flush, fsync and release. Kernel credentials, mount flags, access from
actual peer processes and the lifecycle of a live FUSE device require
separate native tests.

## Scope of the patch

- Upstream SecureBuffer uses dedicated non-core mappings with checked memory
  locking and erasure before unmapping. The encrypted header input uses an
  ordinary buffer. Decrypted headers, cipher schedules and derived keys
  remain in SecureBuffer. This does not cover every stack or runtime copy.
- The upstream keyfile reader takes one binary stream. It cannot load
  smartcards, plugins, directories or named files. Only the three supported
  single ciphers are tried. Upstream implements key mixing, KDF, header
  processing, XTS, sector addressing, encryption and decryption.
- The worker checks login identity, disables tracing and core dumps, locks
  the source, restricts descriptor rights and enters Capsicum before it
  reads credentials. It serializes read-modify-write and aligned I/O.
  Sync failure remains visible through subsequent I/O and close.

Only the test harness supplies the source identity here. A production
supervisor still needs to pin and authorize the source, coordinate the
privileged engine's source lock, own publication and verify final release.
The existing marker-5 guardian's login-user regular-file protocol requires
a canonical name, a single-link 0600 file and a separate worker lock.
Production integration needs a verified user FUSE handoff, live close and
filesystem tests. The root character-provider path stays separate. Never
enable `allow_other` to bridge them. The control does not qualify a vault
mode, prove independent write interoperability or replace a security review.
