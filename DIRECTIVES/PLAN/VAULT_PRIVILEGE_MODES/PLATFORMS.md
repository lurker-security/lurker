# Vault engines and platform work

Status — TODO

Apply the [mode contract](README.md#acceptance-contract) and
[upstream evidence](../../../docs/research/vault-privilege-modes.md).
These are engineering targets. “Existing” means a code path to verify.
“Candidate” and “Blocked” stay disabled in clients until qualified.
An authorized filesystem step may be used in Unprivileged mode when the
crypto engine stays under the caller's identity. Evaluate the entire
lifecycle including raw open separately from a normal filesystem mount.

| File vault target | Privileged | Unprivileged | First decisive check |
| --- | --- | --- | --- |
| Linux × 6, LUKS2 | Existing dm-crypt | Candidate private cryptsetup storage backend | Stock dm-crypt exchanges 4 KiB-sector AES writes with the user engine |
| Linux × 6, LUKS1 | Existing dm-crypt | Candidate same engine, separate format checks | Same test with PBKDF2 and 512-byte sectors |
| Linux × 6, VeraCrypt | Existing cryptsetup TCRYPT | Existing private VeraCrypt and LKL | Both selectable by a non-root caller, sequential interoperability |
| macOS, VeraCrypt | Candidate authorized native service | Existing login route, classify each filesystem step | Verify actual authority for exFAT, APFS and ZFS separately |
| FreeBSD, VeraCrypt | Existing private VeraCrypt and md | Candidate file-only engine with user FUSE or filesystem broker | Remove root crypto and prove user-sector persistence |
| OpenBSD, VeraCrypt | Existing private VeraCrypt and vnd | Blocked with current engine, even for open only | Root handles credentials before the inner filesystem mount |
| NetBSD, VeraCrypt | Candidate, engine missing | Candidate, engine missing | Establish a compatible maintained engine before either route |
| DragonFly BSD, VeraCrypt | Existing private tcplay subset | Blocked with current engine and stable interfaces | No qualified user payload path independent of native mapping |
| DragonFly BSD, LUKS1 | Existing legacy native adapter | Blocked with current adapter | Preserve existing behavior, no inference from Linux |
| DragonFly BSD, LUKS2 | No native adapter | No user adapter | Outside the Linux LUKS2 target, keep unavailable |

Other non-Linux LUKS ports remain in [native integration work](../BACKEND_INTEGRATIONS.md).
Follow [stable eligibility](../../SPECS/DEVELOPMENT.md). Exclude custom host
kernels, development OS features, network storage relays, guest appliances
and whole-volume plaintext scratch copies. Record exactly which filesystem,
provider or authority is missing if an experiment stops.

## 1. One Linux implementation, six package decisions

- [ ] Split the tool requirements in `system.rs` and `userspace.rs`.
  Move the narrow VeraCrypt crypto calls, version and raw-image layout
  behind a provider interface. Share locking, staged publication, filesystem
  selection, barrier handling, close and recovery. Keep provider-specific
  credential and geometry rules. Never load an unrelated crypto executable
  to probe a mode. Distinguish native cryptsetup from a private LUKS provider.
- [ ] Keep native file leases, administrator-controlled tools and the
  source checks in `linux_source.rs`, `linux_loop.rs` and `linux_workflow.rs`.
  Exercise both native LUKS versions via cryptsetup's LUKS path. Open
  VeraCrypt via `cryptsetup open --type tcrypt --veracrypt` without the private
  VeraCrypt creator for existing files. Keep the creator restricted to creation.
  Explicit Privileged must work when all login-user backends are absent.
- [ ] Keep the login-user VeraCrypt file-only branch, blocked elevation,
  root refusal, source lock, sub-sector handling and backing-file barriers.
  Preserve crypto protocol 4 and filesystem protocol 5 compatibility for
  existing sessions. Give the LUKS provider its own capability and version.
  Never pretend an upstream VeraCrypt executable implements the private contract.
- [ ] Use the existing `lurker-fs` LKL path first for Btrfs with zstd,
  then ext4, XFS, NTFS, exFAT and FAT32. Try installed ordinary-user
  formatters against a private decrypted regular file. Qualify each formatter
  and writer separately. Prefer native filesystem assistance only when
  the user route is unavailable, e.g. investigate an identified single-vdev
  ZFS pool separately. Never authorize a general mount of an arbitrary
  image or enable FUSE `allow_other` to get around access failure.
  If a safe handoff is unavailable, disable that combination.

### Login-user LUKS implementation

1. **Build a bounded provider.** Check whether upstream has a suitable
   supported sector interface. Otherwise use one verified, maintained
   cryptsetup source revision for the matching metadata API and internal
   storage backend inside a private executable. Verify release signatures,
   source, patches and license obligations. Use an established provider such
   as libgcrypt. Give each supported algorithm a known-answer test and a
   kernel reference comparison. Reject kernel-only and implicit mapper
   fallback. Treat the internal interface as version-specific and retest on
   upgrades. No copied cipher, keyslot, diffuser, KDF or tweak implementation.
2. **Own the source.** Pin the regular file before identification. Prove
   that every upstream reopen targets that inode. Coordinate libcryptsetup's
   metadata locks with Lurker's source lock and cross-mode exclusion. A
   second open description can conflict with the process's own flock.
   Reproduce this early. Preserve exclusion through metadata load, writes
   and teardown. Do not disable locking globally or insert an unprotected
   unlock/relock interval. Stop if the upstream integration cannot do this.
3. **Load without activating.** Use the upstream parser and validation.
   Reconcile primary and secondary metadata without opportunistic writes
   during open. Verify on disposable copies that ordinary inspection,
   wrong credentials and refusal leave all header bytes intact. Audit
   automatic header recovery and external token loading before accepting
   files. Refuse unsafe recovery states before mutation.
4. **Admit a narrow interoperability set.** Start with ordinary attached
   headers, one software-encrypted data segment, XTS/plain64, a supported
   key length, bound password or binary keyfile slots and known data units.
   Let upstream verify slot, digest and segment association. Obtain the
   volume key in-process through `crypt_volume_key_get` or its supported
   equivalent. Load the data cipher from the payload, not a keyslot cipher.
   Reject unknown requirements, detached metadata, multi-segment or
   reencryption states, unbound-only keys, null/linear ciphers, integrity
   tags, OPAL, unsupported tokens and ambiguous geometry. Preserve the
   separately qualified privileged import path without automatic retry.
5. **Bound every byte.** Check file length, payload offset, declared or
   dynamic extent, IV offset and sector size before exposing any view.
   Distinguish 512-byte address units from 512/4096-byte encryption units.
   Use upstream IV semantics. Never infer large-IV behavior from sector
   size alone. Reject overlap with metadata, arithmetic overflow,
   misalignment and partial trailing units. Do not pass through discard,
   hole punching, truncation or growth. For filesystem tools that issue
   partial writes, serialize affected whole units and require read,
   upstream transform, write, sync and error propagation tests. Keep
   aligned operations from racing partial ones.
6. **Prove both directions.** Compare first, last, random, adjacent and
   boundary-crossing blocks using fresh test data and stock cryptsetup
   mapping the same closed file. Check header regions unchanged. Do this
   before any filesystem test. Repeat for each method, cipher and sector
   size offered. Then use LKL and qualified native filesystems. Include
   wrong passwords, keyfile bytes with NULs, multiple bound slots and
   non-default actual KDF costs within policy.
7. **Create as the caller.** Use stock cryptsetup format APIs or CLI
   against private files. Preserve `workflow.rs` and the
   [exact create profiles](../../SPECS/CATALOGS/VAULTS.md). No privileged
   `luksFormat`, raw key export, test KDF settings, or perf switches meant
   only for dm-crypt on the user route. Verify the configured entropy
   source. Read back actual slot costs, key length and geometry. Reject
   out-of-policy values.
   Complete filesystem initialization, login ownership, flush, close,
   independent reopen and verification before qualifying publication.
   Keyslot management remains a separate action.

### Per-distribution qualification

Use [Linux setup](../../ENVIRONMENT_SETUP/LINUX.md) and its native package
tools. Test all six choices on **each** row. Record installed versions,
effective policy, architecture, booted kernel, cryptsetup backports, crypto
library features and FUSE permissions. Never assume a family-wide pass.

| Host | Specific work beyond the common matrix |
| --- | --- |
| Arch Linux | Run the pacman artifact against current rolling libraries. Recheck updated SONAMEs, native cryptsetup and FUSE3 after upgrade. |
| Debian | Check the installed DEB with split cryptsetup utilities/runtime libraries, vendor security backports, mount tools and user FUSE access. |
| Ubuntu | Check the Ubuntu DEB independently. Exercise graphical and terminal sessions under the installed AppArmor policy and restricted user namespace settings. |
| Fedora | Test the RPM with SELinux enforcing where configured. Verify labels on installed helpers, runtime paths and mounts. Test crypto-policy denials without changing policy. |
| openSUSE Leap | Verify the Leap RPM, actual LSM, mount-helper permissions, FUSE3 ABI and available formatters. Do not inherit Fedora results. |
| Gentoo | Record Portage USE flags, keyword and library choices, enabled kernel ciphers, dm-crypt and FUSE. Test a minimal installation with one optional component absent. |

Use vendor inventories and policy documentation as starting points. Runtime
probes and installed tests decide availability.

- https://archlinux.org/packages/core/x86_64/cryptsetup/
- https://packages.debian.org/trixie/cryptsetup-bin
- https://documentation.ubuntu.com/server/how-to/security/apparmor/
- https://packages.fedoraproject.org/pkgs/cryptsetup/cryptsetup/
- https://doc.opensuse.org/release-notes/x86_64/openSUSE/Leap/16.1/html/release-notes-leap-161/
- https://packages.gentoo.org/packages/sys-fs/cryptsetup

## 2. VeraCrypt outside Linux

Use the [filesystem catalog](../../SPECS/CATALOGS/FILESYSTEMS.md) to filter
older platform case tables. For every proposed split, prove regular-file
create, keyfile and password delivery, payload access, raw open/close,
filesystem lifecycle and durable shutdown independently. A filesystem
broker can never supply missing user-level cryptography.

### macOS

- [ ] Remove the Linux-only selector rejection for admitted files in
  `lib.rs`. Stop reporting every row as privileged in `macos.rs`. Keep
  normal file creation, native macFUSE, `hdiutil` attachment and busy-first
  `diskutil` unmount in the login session. Check for implicit elevation
  including upstream service subprocesses, especially during formatting.
  Split `--filesystem=none` from formatting if the combined operation
  would grant authority to the crypto engine.
- [ ] Verify exFAT first, then FAT32, APFS, NTFS via the supported FSKit
  extension, and the Btrfs/XFS guardian separately. Audit `macos/zfs.rs`
  including detection and export. An unavoidable authorized filesystem
  operation must be disclosed and scoped to the verified sole vdev.
  Do not run privileged ZFS detection opportunistically on other volumes.
- [ ] For a distinct Privileged path, assess an administrator-installed,
  signed helper with OS authorization, validated caller identity and
  per-session scope. Prove genuine protected ownership and teardown of
  the file-backed mapping without breaking login-session discovery or
  user-only tools. If the only difference is adding sudo to the same
  ordinary operation, leave Privileged disabled with a reason. Keep device
  authorization separate. Test on the assigned Apple silicon Mac.
  https://developer.apple.com/documentation/servicemanagement/smappservice

### FreeBSD

- [ ] Keep the privileged private engine, `mdconfig`, native mounts and
  marker5 guardian. Verify 512-byte identity, source correlation, live
  completion and flush acknowledgment. Do not weaken its root registry.
- [ ] Port Lurker's file-only transport changes to an independent
  user build. Verify fusefs, user mounts, device permissions and library
  ABI. Test Btrfs/XFS with a file-backed user LKL worker before assuming
  the privileged guardian accepts a file. Test UFS2 and UFS1 with a
  restricted filesystem handoff if necessary. Evaluate compatible ext4,
  exFAT, NTFS and ZFS separately. Stop a split route if a privileged
  consumer cannot safely use the clear view without exposing it broadly.

### OpenBSD

- [ ] Preserve privileged native FFS synchronous writes, vnd identity,
  authenticated auxiliary generation, shutdown ordering and import limits.
- [ ] Grey out Unprivileged, including when a user can authorize filesystem
  work. Native FUSE mount and unmount require root. The current crypto
  engine also requires root. Never offer a fully user-run FUSE route.
- [ ] Revisit only if a separate user-only VeraCrypt sector engine can
  unlock and serve the file independently of privileged FUSE setup.
  Use an existing local descriptor transport if available. Investigate whether a narrowly
  authorized filesystem service can set up and release native FUSE while
  the data path stays under the user, then present only the clear view
  to the filesystem. Native `fuse_chan_fd` is evidence of a descriptor,
  not proof of safe delegation. Require user-only raw open or keep that
  action disabled. Never classify an elevated key-bearing process that
  later drops root as Unprivileged. If the split fails, retain Privileged
  only. Start with FFS and verify the actual vnd credentials on each I/O.
  https://man.openbsd.org/fuse_chan_fd.3

### NetBSD

- [ ] Coordinate with the pending native VeraCrypt port. First verify a
  supported build or a maintainable private upstream adaptation against
  stock VeraCrypt files. No CGD substitution or homemade header reader.
  For Privileged, prove private image attachment, vnd geometry, WAPBL
  flush and detach. For Unprivileged, test PUFFS permissions, ReFUSE and
  `rump_ffs` on FFS images. Prove cache coherence, locking, credential
  isolation, namespace changes and recovery. Keep both disabled until
  each has its own evidence. Directory-engine success is insufficient.

### DragonFly BSD

- [ ] Grey out Unprivileged for both LUKS1 and VeraCrypt. Report the
  privileged encrypted-file attachment and mapper dependency, even for
  raw open. Do not enable either based on FUSE presence, filesystem
  authorization or group membership. Keep LUKS2 unavailable in both modes.
- [ ] Keep the native privileged `lurker-tcplay` subset. Check the pinned
  source, wrapper, `SHA512-VC`, password/keyfile limits, native mapping
  identity, full initialization and final ciphertext sync. Test interchange
  with stock VeraCrypt using a common FAT32 fixture. Keep HAMMER2/UFS1
  native. Retain read-only mapping refusal where protection is ineffective.
- [ ] Verify whether a maintained user-level provider can serve payload
  I/O without privileged vnode or mapper setup for the ciphertext. Header
  support alone is insufficient. A privileged formatter cannot fix this.
  Require a stable local filesystem transport. Stock 6.4 FUSE writes are
  disabled and `xdisk` is a remote service. Keep this mode disabled until
  those conditions change or another eligible path is proven. Do not run
  the retained development kernel workflow. Recheck LUKS1 separately
  against its old cryptsetup implementation and SHA-256 profile.
  https://man.dragonflybsd.org/?command=xdisk&section=ANY
