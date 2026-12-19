# External FreeBSD LKL host driver

This maintainer recipe produces a staging directory. For release use,
[deliver the helper](../../../../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions)
with its sources and patches if a suitable package is unavailable.
The upstream port alone does not supply the Lurker integration.

This recipe builds a native FreeBSD filesystem tool, separately from Lurker's
private encryption backends and packages. It embeds Linux Kernel Library
filesystem code in a FreeBSD ELF process using native threads, disk I/O and
host-installed FUSE 2. It uses no virtual machine, Linuxulator or network
filesystem. The FreeBSD `fusefs` module and FUSE userspace library remain host
prerequisites.

The source is the official `filesystems/lkl` port's Linux revision
`86dd3afb590eccc1903611bdaa8bac87757eb80d`, with all seven port patches pinned
at FreeBSD ports revision `46cf3d9696491c61d91ecd22db11c7f7c1e62c24`.
`host-io.patch` applies after those patches. The full source is GPLv2; the
builder retains `COPYING` and exact source, patch, compiler and binary
identities in its output.

https://github.com/lkl/linux/tree/86dd3afb590eccc1903611bdaa8bac87757eb80d

https://github.com/freebsd/freebsd-ports/tree/46cf3d9696491c61d91ecd22db11c7f7c1e62c24/filesystems/lkl

Build as an ordinary user on FreeBSD amd64, with the port's native GCC 14,
binutils, GNU make, GNU bc, GNU stat, GNU sed, Bison, Python and FUSE 2 headers:

```sh
python3 tools/environment/scripts/build-freebsd-lkl.py --guardian \
  --work-dir /absolute/user-owned/build/lkl \
  --output /absolute/user-owned/output/lkl
```

Inspect its `host-tool.json`, source/patch/kernel pins and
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
