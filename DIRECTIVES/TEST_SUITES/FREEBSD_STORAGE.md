# FreeBSD storage observations

Use this specification for the FreeBSD S03/S04 adapter work.
These cases remain unregistered. The metadata reader alone does not complete a storage case.
Use STORAGE_FRONTENDS.md for the complete lifecycle and mounted payload requirements.

## GELI password profile

Use `read_geli_smoke_profile()` on the original read-only descriptor for the fixed 512 MiB file.
Require a regular file with one link. Read the final 512-byte provider sector twice.
Require stable file identity, ownership, mode, link count, size, and metadata during observation.
Do not change the descriptor offset or write to the image.

Require the fresh version 7 GELI format, only the native AUTORESIZE flag (`0x200`), AES-XTS, a 256-bit native key-length field,
4096-byte encrypted sectors, one keyslot, and 600000 PBKDF2 iterations.
Require the stored provider size to equal 536870912 bytes.
Verify the native metadata checksum before accepting the profile.
Keep salt, encrypted master keys, checksum bytes, and the full metadata sector in memory.
Publish the selected profile fields and checksum result only.
Do not publish private fields or their digests.

Use the native layout and checksum range from FreeBSD:
https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/geom/eli/g_eli.h

Use the native initializer default for AUTORESIZE. Do not add a product option to change it.
https://github.com/freebsd/freebsd-src/blob/releng/15.1/lib/geom/eli/geom_eli.c

Run `test_freebsd_geli_profile.py` on FreeBSD for bounded reads, changed metadata, wrong profiles,
checksum refusal, descriptor access, and private output checks.
Its generated sectors provide parser evidence only.

Run `test_freebsd_geli_profile_native.py` on an assigned FreeBSD VM with the stock `geom_eli` module loaded.
Use the original host lock and protected OS Python. Create a private 512 MiB image and a native MD provider.
Run the native GELI initializer with the fixed profile. Send the generated password through private stdin.
Discard initializer output. Keep the password in memory only.
Use the same in-memory password for native GELI attach through private stdin.
Bind the active decrypted provider to the original MD consumer with `freebsd_geli_identity()`.
Create UFS2 on that owned provider. Read its native superblock with `freebsd_ufs2_identity()`.
Detach GELI normally before MD detach. Do not use force.
Detach the original MD provider before the closed-image profile read.
Require acceptance of the native metadata and refusal of a changed checksum in memory.
Remove only the owned image. Require the initial device inventory before lock release.

Run `test_freebsd_geli_control.py` for refusal, ambiguous attachment, pending command, and cleanup checks.
Do not repeat an uncertain native action. Retain its image and lock.
These fixture checks provide no installed product acceptance. The complete S03/S04 lifecycle remains required.

## Remaining native admission

Use the original FreeBSD host lock and protected OS Python for administrator observations.
Bind the exact source file to its native MD provider and GELI provider before mounted I/O.
Use `freebsd_md_identity()` with `/sbin/geom md list UNIT` for MD backing admission.
Match the native `MD-DEV` and `INO` values to the original file device and inode.
Require one vnode provider, exact byte length, 512-byte provider sectors, and writable access.
Do not use the displayed filename as the backing identity.
Use `freebsd_md_units()` to validate a complete native unit list. Unknown or repeated names are errors.
Run `test_freebsd_md_identity.py` for reused units, changed geometry, duplicate metadata, and wrong source refusal.

Use `freebsd_geli_identity()` with `/sbin/geom eli list UNIT.eli` for the fixed smoke profile.
Require one active version 7 AES-XTS provider with a 256-bit native key-length field and only AUTORESIZE.
Require its sole consumer to be the admitted MD unit, with native read, write, and exclusive access.
Require 536870912 backing bytes with 512-byte sectors and 536866816 decrypted bytes with 4096-byte sectors.
Do not use volatile open counts or crypto acceleration selection as persistent identity.
Run `test_freebsd_geli_identity.py` for source replacement, wrong extents, read-only access, changed profiles,
and ambiguous topology. The native fixture test must also admit a real unlocked GELI provider.
Keep a refused or uncertain original attach, its source, and its host lock. Do not guess a detach target.

The stock FreeBSD driver derives these identity fields from its backing vnode:
https://github.com/freebsd/freebsd-src/blob/releng/15.1/sys/dev/md/md.c

Use the native descriptor probe for the mount identity and caller checks.
Use the installed CLI or helper for every product storage action.
Keep generated credentials out of arguments, logs, requests saved to disk, and reports.

## Mounted UFS2 source chain

Use `freebsd_ufs2_identity()` with `/sbin/dumpfs -s PROVIDER` for the fixed smoke filesystem.
Require UFS2, the 65536-byte superblock offset, positive filesystem ID words, and the complete GELI extent.
Check fragment size, block size, shifts, and masks. Keep mutable times, free space, and mount names out of persistent identity.
Run `test_freebsd_ufs2_identity.py` for wrong formats, zero IDs, incomplete extents, and inconsistent geometry.

Use `administrator_freebsd_storage_source()` for the administrator's read-only chain observation.
Supply the original host lock, image identity, MD unit, and caller descriptor mount identity.
Use protected OS Python. Do not load the caller's compiled probe into the administrator process.
Require a private caller-owned image and mounted root, native writable UFS mount flags, one MD backing vnode,
one GELI provider and consumer, the fixed GELI profile, and stable native character-device nodes.
Match the UFS2 superblock ID to the caller's positive descriptor FSID.
Observe the full chain twice. Reopen both paths and compare their held objects before accepting it.
Do not use product output as source-chain authority.

Run `test_freebsd_storage_identity.py` for foreign backing files, wrong consumers, changed filesystem IDs,
duplicate or read-only mounts, failed native commands, changed observations, and invalid requests.
Keep a timed-out original native observer alive until its natural completion. Do not repeat it to replace a failed result.

A profile result does not authorize attach, detach, unmount, or removal.
Require original resource ownership and native release before fixture retirement.
Preserve the source, original processes, and host lock when an observation is uncertain.
