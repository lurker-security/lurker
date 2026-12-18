# What privilege changes for a file vault

Engineering assessment, 2026-12-18. Repository baseline `96b88a548`.
The [support catalog](../../DIRECTIVES/SPECS/CATALOGS/README.md) owns current
support. This study distinguishes upstream facilities, Lurker code, a local
feasibility test and inferences that still need native evidence.

## Which boundary matters?

Assess vault authority separately from filesystem authority. A login-user
engine can need an authorized formatter or mount service. For that
operation the filesystem and its parser carry the corresponding privileged
risks even when the keys live only in the user process. A silent sudo call
still uses administrative authority.

A journalist can have two different problems. A source can hand them a
maliciously constructed disk image. Spyware can already have the journalist's
login permissions. Moving filesystem parsing out of the host kernel helps
with the first problem. Giving that parser the whole login account, or
exposing the whole decrypted disk to that account, leaves the second problem.

| Threat | Privileged native mapping | Login-user crypto and filesystem |
| --- | --- | --- |
| Copy of a closed vault, no surviving secret | Password entropy, every usable keyslot and the recorded KDF determine the offline attack cost. | Same for identical bytes. Files copied outside the vault, swap and backups have separate exposure. |
| Hostile header or filesystem | Header processing can run elevated. A kernel filesystem consumes untrusted data even on a read-only mount. | A compromised parser initially has the worker's authority. The host FUSE driver, mount helper and kernel remain trusted. macOS can still parse the filesystem in the host even without an admin prompt. |
| Same-account spyware during use | The user's accessible files can be copied. Linux dm-crypt keeps the live mapping key in the kernel after setup. Input, caches and apps are still exposed. | Same file exposure plus long-lived key material in a process and potentially readable raw sectors including unallocated space. File mode 0600 does not separate processes of one UID. |
| Host rootkit | Assume exposure for secrets typed, keys loaded and data available during compromise. | Same. A closed vault with independent unavailable credentials can remain confidential. A subsequent unlock on that host can give it away. |
| Ciphertext modification, rollback or disappearance | Normal XTS profiles give no general payload authentication or freshness. | Same. A successful password check or clean filesystem check cannot prove provenance. |

NIST SP 800-111 distinguishes virtual disks, full-disk protection and file
encryption. Use whole-device protection for traces outside a vault. SP 800-57
Part 1 treats key exposure as a lifecycle problem. If a **volume key** may
have escaped, a password change alone is inadequate. Recover on a trusted
system with new key material, preferably by creating a fresh vault and
verifying a controlled copy. This cannot recall stolen data or old snapshots.
Halderman et al. demonstrated key remanence on the hardware they tested.
Their paper does not establish a universal time to erasure on current devices.

- https://csrc.nist.gov/pubs/sp/800/111/final
- https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final
- https://man7.org/linux/man-pages/man8/cryptsetup-luksDump.8.html
- https://veracrypt.io/en/VeraCrypt%20Volume%20Format%20Specification.html
- https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman_html/

## Cryptographic decisions

Retain the [fixed profiles](../../DIRECTIVES/SPECS/CATALOGS/VAULTS.md).
For new Linux vaults prefer LUKS2 with Argon2id, subject to real memory
availability. LUKS1 uses PBKDF2. Lurker's normal VeraCrypt SHA-512/PIM 0
profile uses PBKDF2-HMAC-SHA-512. Upstream also documents Argon2id. Do not
infer that cryptsetup's TCRYPT reader, the private builds and tcplay accept
the same optional features. A single weak alternate credential can defeat
the benefit of a stronger slot. Record actual KDF outputs during qualification.

NIST SP 800-38E covers **XTS-AES confidentiality**. It does not validate
Serpent, Twofish, this software, a whole volume format or its key handling.
RFC 9106 supplies Argon2 guidance and vectors. LUKS2 has optional integrity
configurations with different layout and driver requirements. Never interpret
one as ordinary XTS, add private authentication fields, or imply protection
against replay. No compliance or government endorsement follows from these sources.

- https://csrc.nist.gov/pubs/sp/800/38/e/final
- https://www.rfc-editor.org/rfc/rfc9106.html
- https://www.kernel.org/pub/linux/utils/cryptsetup/LUKS_docs/on-disk-format.pdf
- https://gitlab.com/cryptsetup/cryptsetup/-/blob/v2.8.9/docs/on-disk-format-luks2.pdf
- https://man7.org/linux/man-pages/man8/cryptsetup-luksFormat.8.html
- https://veracrypt.io/en/Header%20Key%20Derivation.html
- https://veracrypt.io/en/Security%20Model.html

## Linux evidence

### Separate unlocking, sector access and filesystem access

The public libcryptsetup API supports loading a header, recovering a verified
volume key for an enrolled credential and reporting offsets and sector size.
A successful `--test-passphrase` supplies no writable payload. Normal
activation delegates to device-mapper. In upstream 2.8.9 the
`crypt_storage_*` implementation is internal. Compare the public symbol map
with the crypto backend and storage wrapper. The wrapper also illustrates
kernel fallback. Linking a distro shared library alone cannot provide this
private API. Check for an upstream supported interface at each update.

- https://raw.githubusercontent.com/mbroz/cryptsetup/v2.8.9/lib/libcryptsetup.h
- https://raw.githubusercontent.com/mbroz/cryptsetup/v2.8.9/lib/libcryptsetup.sym
- https://raw.githubusercontent.com/mbroz/cryptsetup/v2.8.9/lib/crypto_backend/crypto_storage.c
- https://raw.githubusercontent.com/mbroz/cryptsetup/v2.8.9/lib/utils_storage_wrappers.c
- https://docs.kernel.org/admin-guide/device-mapper/dm-crypt.html

**Local evidence, limited to disposable files on one Arch Linux host.**
An ordinary account with no effective capabilities used cryptsetup 2.8.9
and a temporary, single-threaded FUSE adapter linked to the upstream storage
backend with libgcrypt. The stock FUSE mount helper was available. No sudo,
host loop or dm mapping was needed. A second mount used fuse2fs 1.47.4.
The test wrote and synchronized data, closed both layers, reopened and
compared bytes, then ran a non-writing ext filesystem check.

| Fixture | Geometry and credentials | Evidence |
| --- | --- | --- |
| LUKS1, AES/Serpent/Twofish | 128 MiB file, XTS/plain64, 512-bit combined keys, 512-byte data units, PBKDF2/SHA-512 | All three round trips passed. QEMU also wrote the AES file and the separate adapter read those bytes. |
| LUKS2, AES/Serpent/Twofish | 128 MiB file, XTS/plain64, 512-bit combined keys, 4096-byte data units, Argon2id | All three round trips passed using the same adapter on both sides. No independent dm-crypt interoperability result. |

The test used generated credential bytes. AES used the ordinary 5-second
target and LUKS2 requested 1 GiB. The other ciphers used a reduced 200 ms
target and LUKS2 requested 64 MiB. The harness and fixtures were temporary.
No packaged helper, LKL, Btrfs, full credential matrix, adverse shutdown,
or non-Linux path was validated. fuse2fs warned that it did not use the
journal. A self-round-trip can conceal identical errors in both directions.
These results justify a prototype. They do not qualify a release.

**Alternatives.** QEMU 11.1.4 rejected LUKS2. Its documented standalone LUKS
driver and local FUSE file export can provide an independent LUKS1 check.
UDisks can authorize operations for active sessions through polkit. Its
privileged daemon and kernel-backed device path remain in the trust boundary,
and availability varies by seat and policy. Unlocking through that privileged
broker would give it a crypto role. Keep the host's existing
`fusermount3` facility for ordinary user mounts. Linux documents the
setuid helper, default access restriction and `nosuid,nodev` enforcement.

- https://www.qemu.org/docs/master/system/images.html#luks
- https://www.qemu.org/docs/master/tools/qemu-storage-daemon.html
- https://storaged.org/doc/udisks2-api/latest/udisks.8.html
- https://docs.kernel.org/filesystems/fuse/fuse.html

### Why the two privileged Linux routes also need attention

The [native workflow](../../lurker/crates/lurker-core/src/linux_workflow.rs)
opens both formats with cryptsetup. VeraCrypt creation uses a private
creator. Upstream 2.8.9 release notes cover malformed LUKS metadata,
keyring ownership and TCRYPT header memory protection. Inventory the actual
vendor patches as well as the version. A verified package hash alone
cannot answer which fixes are present.

The Linux kernel threat model expressly discusses malicious filesystem
images that require privileged mounting. For an informant-supplied vault,
the operator's willingness to unlock it is weak evidence of filesystem
safety. `mount_open_mapper` checks a filesystem allowlist but does not
consistently request `nosuid,nodev` or bind the detected driver for every
normal mount. Explicit mount restrictions reduce exposure after mount.
They cannot protect a vulnerable parser during mount.

- https://www.kernel.org/pub/linux/utils/cryptsetup/v2.8/v2.8.9-ReleaseNotes
- https://docs.kernel.org/process/threat-model.html
- https://man7.org/linux/man-pages/man8/mount.8.html

## VeraCrypt across operating systems

The Linux, macOS and FreeBSD/OpenBSD builders pin upstream `7afc449f2bc6`
with different patches. Check each final binary independently. In upstream
`MountVolumeRequest::RequiresElevation` the macOS branch exempts regular
files. Elsewhere the caller normally needs admin authority. With userspace
crypto, `MountAuxVolumeImage` can still attach a disk even when filesystem
mounting is suppressed. That is why selecting `nokernelcrypto` alone cannot
deliver the Linux login-user path.

- https://veracrypt.io/en/Supported%20Operating%20Systems.html
- https://github.com/veracrypt/VeraCrypt/releases/tag/VeraCrypt_1.26.31
- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/CoreServiceRequest.cpp
- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/CoreUnix.cpp

**Linux.** The [private patch](../../lurker/native/linux/userspace/patches/veracrypt.patch)
bypasses loop creation for the narrow file-only path, refuses root and
blocks elevation. The [orchestrator](../../lurker/crates/lurker-core/src/userspace.rs)
passes a decrypted FUSE pathname to the formatter and LKL. The pinned
FUSE service checks UID. It cannot distinguish the filesystem worker from
other processes under that UID. A private path is useful against other users.

The [earlier Linux study](linux-userspace.md) describes a historical
`--unprivileged` switch and desktop selector. At this baseline the
[core router](../../lurker/crates/lurker-core/src/actions/route.rs)
selects eligible files automatically. The [new plan](../../DIRECTIVES/PLAN/VAULT_PRIVILEGE_MODES/README.md)
keeps automatic defaults when the user omits the new two-value option.

- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Driver/Fuse/FuseService.cpp
- https://github.com/lkl/linux

**macOS.** Upstream uses `hdiutil` for the decrypted image. Native macFUSE
installation and approval can involve changing startup security on Apple
silicon. That is a system policy decision before use. The
[local ZFS adapter](../../lurker/crates/lurker-core/src/macos/zfs.rs)
uses `sudo -n` for native tools, including daily work. The
[guardian tools](../../DIRECTIVES/ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md)
run under the login account. Classifying all Mac files by the helper's UID
or its current `Privileged` session value would mislabel some paths.

- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/MacOSX/CoreMacOSX.cpp
- https://github.com/macfuse/macfuse/wiki/Getting-Started
- https://support.apple.com/guide/security/securely-extending-the-kernel-sec8e454101b/web

**FreeBSD.** Upstream calls `mdconfig`. The native
[guardian](../../DIRECTIVES/ENVIRONMENT_SETUP/native/freebsd/lkl/README.md)
depends on an identified provider. Enabling user FUSE mounts alone does
not remove that provider or the root session registry. A direct file
adapter feeding a login-user LKL instance is plausible, with separate
daemon, permissions, persistence and close tests.

- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/FreeBSD/CoreFreeBSD.cpp
- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sbin/mount_fusefs/mount_fusefs.8
- https://raw.githubusercontent.com/freebsd/freebsd-src/main/sys/kern/vfs_mount.c

**OpenBSD 8.0.** A fully ordinary-user FUSE mount is ruled out. Both mount
and unmount require the superuser. The kernel also checks privilege for
`vnd` configuration. There are two mounts to distinguish here. VeraCrypt
exports decrypted sectors through an auxiliary FUSE filesystem and attaches
the image with `vnconfig` before Lurker mounts the user's inner filesystem.
Even raw open uses that first stage. In the
[BSD VeraCrypt adapter](../../lurker/crates/lurker-core/src/bsd/veracrypt.rs),
`unlock_with_managed` passes credentials to `invoke` with
`--filesystem=none`. The latter requires effective UID 0. The current
engine therefore fails even the more permissive filesystem-only exception.

An independently functioning user-owned sector service would change the
question. A separate authorized process could be considered solely to
attach the already decrypted view for filesystem work. This is unproven.
Running the current core as root and dropping privilege later still fails.
Keep Unprivileged disabled. A future split would still require administrator
authority on every native FUSE mount and unmount.

Lurker's [OpenBSD CryFS route](../../lurker/crates/lurker-core/src/folder/openbsd.rs)
illustrates the distinction. It confines normal ciphertext I/O to the
invoking account and regains root for FUSE setup. The adapter explicitly
requires Privileged. Its [directory workflow](../../DIRECTIVES/SPECS/CATALOGS/FOLDERS.md)
offers a reference for mount identity and cleanup. It supplies no
independent VeraCrypt sector service or proof of a keyless handoff.

- https://man.openbsd.org/OpenBSD-8.0/fuse_mount.3
- https://raw.githubusercontent.com/openbsd/src/master/sys/kern/vfs_syscalls.c#L109
- https://raw.githubusercontent.com/openbsd/src/master/sys/dev/vnd.c#L385
- https://raw.githubusercontent.com/veracrypt/VeraCrypt/7afc449f2bc69366e8b67b82ad66201325d318c3/src/Core/Unix/OpenBSD/CoreOpenBSD.cpp

**NetBSD.** No current VeraCrypt adapter. PUFFS permits a useful
investigation. NetBSD's `rump_ffs` can serve an FFS image in userspace,
avoiding the usual vnode device. Kantee describes the security and
development rationale. This supplies neither VeraCrypt support nor proof
that a nested image path, cache flushing and writable operation will work.

- https://man.netbsd.org/secmodel_extensions.9
- https://man.netbsd.org/rump_ffs.8
- https://www.usenix.org/legacy/event/usenix09/tech/full_papers/kantee/kantee_html/

**DragonFly BSD 6.4.2.** Keep both existing methods privileged only.
In the [BSD file-open workflow](../../lurker/crates/lurker-core/src/bsd.rs),
`attach_backing` associates the **encrypted** file with a vnode disk
before either crypto activation and before the open-only return. The
release branch checks `PRIV_ROOT` for `VNIOCATTACH`. The mapper control
node defaults to root/operator 0640. The two engines then diverge.

- [LUKS1](../../lurker/crates/lurker-core/src/bsd/dragonfly/linear.rs)
  uses a protected metadata copy and a linear mapping, then native
  cryptsetup. LUKS2 has no DragonFly adapter in the catalog.
- The [tcplay wrapper](../../lurker/native/dragonflybsd/tcplay/wrapper.c)
  accepts a vnode device for file vaults, checks its VeraCrypt subset,
  and supplies the volume key to a device-mapper `crypt` target. The
  [pinned library](../../lurker/native/dragonflybsd/tcplay/sources.json)
  handling headers in userspace does not remove that dependency.

Neither path qualifies for the filesystem exception. Independently,
`fuse_vop_write` returns `EOPNOTSUPP` unconditionally in the stable branch.
That blocks a straight port of Linux's writable FUSE design even with
administrator approval. A future writable FUSE release alone would still
leave both current crypto activation paths privileged.

- https://www.dragonflybsd.org/download/
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/ede102cd94449fe52fa9da25631d9f15af6d62ef/lib/libtcplay/tcplay.c
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/DragonFly_RELEASE_6_4/sys/dev/disk/vn/vn.c
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/DragonFly_RELEASE_6_4/sys/dev/disk/dm/device-mapper.c
- https://raw.githubusercontent.com/DragonFlyBSD/DragonFlyBSD/DragonFly_RELEASE_6_4/sys/vfs/fuse/fuse_vnops.c#L1294
