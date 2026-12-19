# FreeBSD LKL guardian

Build the [guardian](../../../../BUILD_AND_PACKAGING/packaging/unix-packaging.md#filesystem-components)
separately from the encryption engines. It runs Linux Kernel Library
filesystem code in a native FreeBSD process. The host supplies FUSE 2
and the `fusefs` module.

Use the official FreeBSD `filesystems/lkl` port's source and patches
selected in the [release inputs](../../../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
Apply `host-io.patch` after the port patches. Retain GPLv2 `COPYING`
and the exact source, patch, compiler and binary identities.

https://github.com/lkl/linux

https://github.com/freebsd/freebsd-ports/tree/main/filesystems/lkl

Build as an ordinary user on FreeBSD amd64 with the port's native GCC,
binutils, GNU make, GNU bc, GNU stat, GNU sed, Bison, Python and FUSE 2 headers:

```sh
python3 tools/environment/scripts/build-freebsd-lkl.py --guardian \
  --work-dir /absolute/user-owned/build/lkl \
  --output /absolute/user-owned/output/lkl
```

Inspect its `host-tool.json`, source and patch identities and
native FUSE dependency before installing. The administrator installs only the
finished ELF into protected ancestry, then verifies the installed copy against
the manifest's `binary_sha256` and checks its marker:

```sh
sudo install -o root -g wheel -m 0555 /absolute/output/lkl/lklfuse /usr/local/sbin/lklfuse-host-guardian
sudo /usr/local/sbin/lklfuse-host-guardian --freebsd-guardian-version
```

The marker must be `freebsd-lkl-guardian-5`; an old stock lklfuse binary cannot
satisfy this contract. The driver and native FUSE remain external dependencies,
not private Lurker encryption engines. Every privileged executable and ancestor
must be administrator-controlled. No user-owned build executable is elevated.

Setup installs the guardian as a root-owned regular executable at
`/usr/local/sbin/lklfuse-host-guardian`. If a previous setup used a symbolic link
at the executable path, `verify` reports the guardian as blocked.
Use `apply` to replace that link with the verified copy when the guardian is idle.

Provision a new, empty mountpoint leaf owned by the login account, mode0700,
below a root-owned0711 or0755 parent with protected root-owned ancestry. All
ancestors must permit the login account to traverse them. A direct `/tmp` leaf
or a target inside a user-writable home directory fails the privileged native
pathname checks. Do not change an existing filesystem root to satisfy this
precondition. `/var/run` targets must be reprovisioned after reboot. Lurker's
new-format initialization uses its own journaled `/var/run/lurker-init` parent;
ordinary open uses the requested preprovisioned target and preserves filesystem
metadata. The helper advertises `freebsd_native_guardian_protocol=1`; desktop
checks it before sending native/Auto requests or credentials.
