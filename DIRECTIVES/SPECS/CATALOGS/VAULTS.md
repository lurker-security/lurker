# Vault encryption

See the [vault tables](README.md#vault-encryption) for platform coverage,
[filesystem rules](FILESYSTEMS.md) for inner volumes and
[planned integrations](PLATFORMS.md#planned-integrations) for future work.
[Folder](FOLDERS.md) and [single-file](FILES.md) encryption have their own
credential and format profiles.

## Vault support

VeraCrypt provides upstream releases for Linux, macOS, FreeBSD and OpenBSD.
https://veracrypt.io/en/Supported%20Operating%20Systems.html

Linux supports authorized kernel mappings and login-user file access for
[LUKS](#linux-unprivileged-luks) and [VeraCrypt](#linux-unprivileged-veracrypt).
On DragonFly BSD, Lurker wraps the system `tcplay` for VeraCrypt files
and guarded GPT data partitions. Both use the native device mapper
independently of writable FUSE.

Prefer LUKS2 for new Linux volumes. Keep LUKS1 for compatibility and
DragonFly BSD. Qualify DragonFly cryptsetup versions, patches, profiles
and file and device behavior separately. A successful native CLI lifecycle
does not establish security or recovery qualification.

On OpenBSD, `softraid` uses CRYPTO for one vault file or one eligible
whole disk. Lurker excludes RAID1C because keeping two mirror members
together and managing recovery when they fall out of sync is too
cumbersome for individual vaults.

## Physical-device setup scope

- Support physical-device encryption setup where feasible on Linux, macOS, FreeBSD, DragonFly BSD, NetBSD and OpenBSD. Qualify each backend and device type on its native OS before advertising support.
- Physical-device adapters cover Linux, FreeBSD GELI/VeraCrypt, NetBSD CGD, OpenBSD CRYPTO/VeraCrypt and DragonFly LUKS1/VeraCrypt. FreeBSD checks the complete GEOM topology, partition identity and disk serial before destructive operations; system disks, mounted or consumed providers, and whole disks carrying partitions are refused. NetBSD stores mandatory recovery parameters persistently by checked GPT partition UUID under `/var/db/lurker/cgd/`; wedge numbers are not stable identifiers. DragonFly verifies the GPT storage UUID, offset, size, native device identity and whole-disk consumers before initialization. On macOS, Apple Encryption accepts eligible non-startup data disks and partitions. VeraCrypt accepts guarded external data partitions. Implemented adapters do not establish completed package or full filesystem-matrix qualification.
- Apple Encryption (`apple`) uses `hdiutil` for encrypted image files and `diskutil` for encrypted APFS devices. Startup disks and FileVault management are outside scope.

## Create Profile Scope

- Applies to create flows only.
- `--filesystem` selects the inner filesystem for file containers and supported devices. It does not select a different encryption engine or alter cipher/KDF profiles. Omitting it preserves existing native defaults. Directory engines and Apple devices reject this option.
- Supported `--cipher` values: `aes`, `serpent`, `twofish` for LUKS/VeraCrypt. Apple Encryption uses fixed native profiles and rejects `--cipher`.
- No cascades.
- No user-tunable low-level crypto knobs.
- Keep these profiles hardcoded in code.

## LUKS2 Profiles (Linux)

See the [experimental UFS1 geometry exception](FILESYSTEMS.md#experimental-paths).
The defaults below apply to stable creation.

- `aes`
  - label: `AES`
  - `cryptsetup luksFormat` args:
    - `--type luks2`
    - `-c aes-xts-plain64`
    - `-s 512`
    - `--pbkdf argon2id`
    - `--pbkdf-memory 1048576`
    - `-i 5000`
    - `--use-urandom`
  - extra open args: none

- `serpent`
  - label: `Serpent`
  - `cryptsetup luksFormat` args:
    - `--type luks2`
    - `-c serpent-xts-plain64`
    - `-s 512`
    - `--pbkdf argon2id`
    - `--pbkdf-memory 2097152`
    - `--pbkdf-parallel 4`
    - `-i 10000`
    - `--use-urandom`
  - extra open args: none

- `twofish`
  - label: `Twofish`
  - `cryptsetup luksFormat` args:
    - `--type luks2`
    - `-c twofish-xts-plain64`
    - `-s 512`
    - `--pbkdf argon2id`
    - `--pbkdf-memory 1048576`
    - `--pbkdf-parallel 4`
    - `-i 5000`
    - `--sector-size 4096`
    - `--use-urandom`
  - extra open args:
    - `--perf-no_read_workqueue`
    - `--perf-no_write_workqueue`
    - `--perf-submit_from_crypt_cpus`
  - apply those open args automatically when a Twofish LUKS header is detected

## LUKS1 Profiles (Linux; DragonFly qualified separately)

- Select `--method luks1` explicitly. Linux defaults to `--method luks2`.
- AES, Serpent and Twofish use their respective `*-xts-plain64` modes with 512-bit keys, PBKDF2/SHA-512 and 512-byte sectors.
- Iteration times remain 5000 ms (AES/Twofish) and 10000 ms (Serpent). No Argon2, memory/parallelism options or LUKS2-only format arguments.
- DragonFly's native cryptsetup and kernel algorithms require independent qualification; its adapter must document any compatible fixed profile differences before advertising support.

## Linux login-user file exclusion

For LUKS and VeraCrypt files, Lurker checks the selected inode before
asking for a password. The worker repeats the check under an exclusive
file lock and holds that lock until close. Forced creation checks the
locked destination before staging and again before replacement.

A kernel loop keeps its backing file open. If Linux grants a write lease
on the freshly opened file, Lurker releases it immediately and skips the
loop scan. Otherwise Lurker checks active loop backing identities and
refuses a match or an unverifiable attachment. Another reader, a different
file owner or a filesystem without leases can require this fallback.

## Linux Unprivileged LUKS

The [system-first policy](../DEVELOPMENT.md#linux-luks) limits private
cryptsetup code to the login-user worker. The public library can retrieve
a volume key but does not expose the worker's validated header structures
or its `crypt_storage_*` sector I/O functions. The worker uses these internal
interfaces to check the layout and serve reads and writes without a
privileged mapping.

- The login user creates a private regular file, fills it with random data,
  runs the system `cryptsetup luksFormat` and verifies the resulting profile.
  The [private worker](../../../lurker/native/linux/luks/README.md) uses
  cryptsetup's parser and userspace storage backend for every unlock.
  It locks the original inode, loads a sealed snapshot of its encrypted
  metadata and serves a private FUSE image without activating dm-crypt.
- Both versions require AES, Serpent or Twofish in XTS/plain64 with a
  512-bit key. LUKS1 uses PBKDF2/SHA-512, a 2 MiB payload offset and
  512-byte sectors. LUKS2 requires one dynamic segment at 16 MiB, 512- or
  4096-byte sectors and one to eight bound Argon2id slots.
- The worker bounds key derivation costs and rejects unsupported layouts,
  external tokens and kernel-only crypto. It never repairs the source.
  Closing drains the filesystem, flushes the backing file and releases
  the crypto worker. A busy mount or failed drain retains recovery state.

## Native BSD create profiles

- FreeBSD GELI: AES-XTS with 256-bit component keys (512-bit combined XTS), PBKDF2 with 600000 iterations for passwords, UFS2 inside by default. Encrypted sectors remain 4096 bytes except explicit Btrfs/XFS creation, which uses 512 bytes for the separately installed native LKL filesystem driver. This geometry exception preserves the cipher, key size and password KDF. Password or binary keyfile, never both. Existing volumes retain their recorded geometry.
- Explicit FreeBSD GELI XFS/Btrfs file containers and guarded data partitions use the existing fixed AES-XTS/password-or-keyfile profile with 512-byte sectors and the external native guardian marker5. Native formatters operate on the new decrypted provider; production initialization assigns its new root to the caller through a journaled mount. Existing roots retain their metadata. Writable mount/cleanup requires the live persisted guardian contract. The private VeraCrypt file-container and guarded data-partition routes use its existing fixed cipher/hash/PIM/credential profile and native512 md transport, binding the saved encrypted source and auxiliary-generation recovery proof to the live guardian. Physical leases additionally bind the GPT/serial/geometry proof and revalidate it before recovery. VeraCrypt devices require the private native device-flush protocol1 runtime. Native/core qualification covers all twelve GELI/VeraCrypt XFS/Btrfs device cycles. The mountpoint must be an empty caller-owned `0700` leaf below administrator-controlled, non-writable, traversable ancestors; see `DIRECTIVES/ENVIRONMENT_SETUP/native/freebsd/lkl/README.md`. Installed product/package/frontend qualification remains separate from these admission conditions.
- NetBSD CGD: AES-XTS512, Argon2id v19 (262144 KiB, 3 iterations, parallelism 2), FFSv2 inside by default. Explicit non-FFS selections use a generated disklabel and a data partition. Writable FFS mounts require active NetBSD FFS journaling (WAPBL), which requests backing-device cache flushes at journal commits. Password only. The mandatory `<image>.cgdparams` sidecar contains salt/KDF/recovery parameters; back it up with the image. Only the strict generated profile with the `ffs` verifier (FFS) or `disklabel` verifier (other selected filesystems) is accepted; arbitrary executable `shell_cmd` parameters are rejected.
  For create, open and password changes, Lurker passes validated parameters
  to `cgdconfig` in an exclusively created `0600` file. Each snapshot uses a
  separate `0700` directory in the [checked root runtime](../ARCHITECTURE.md#sessions).
  An unsafe runtime stops the operation. Password changes keep the temporary
  seed in the same private directory until conversion ends. Lurker removes
  the snapshot and directory on success or error.
- OpenBSD softraid CRYPTO uses native AES-XTS and password authentication. It requires a writable attachment and does not accept regular keyfiles.
- DragonFly LUKS1: AES/Serpent/Twofish XTS/plain64 with 512-bit keys, PBKDF2/SHA-256 and 5000 ms iteration time, native UFS inside. Accepts either a password or a binary keyfile. Its cryptsetup 1.1.2-derived implementation has different compatibility constraints from modern Linux; native functional tests do not replace security/maintenance qualification.
- DragonFly unlock validates the LUKS1 header and keyslot geometry for those profiles. It copies at most 16 MiB of metadata into the root-private session registry. The stock `dm_target_linear` module presents that metadata to cryptsetup while the payload stays in the original file. Existing images keep their ownership and on-disk layout.
- Native BSD disk adapters accept regular file containers through root-authorized native file devices. FreeBSD GELI additionally accepts checked GEOM data providers, and NetBSD CGD accepts checked GPT data wedges. Physical providers use the same identity-checked session journal without an owned vnode lease. Filesystem repair remains manual.

- Newly created Linux/BSD container files and recovery metadata belong to the authorized invoking user (mode 0600); newly formatted filesystem roots are private to that user (0700). Linux initializes Btrfs root metadata through an empty `mkfs.btrfs --rootdir` seed; BSD uses a journaled private initialization mount. Never change ownership while unlocking existing storage.

## LUKS Keyslot Management (Linux)

- Each slot accepts either a password or a binary keyfile. Slots are independent alternatives; any one enrolled credential can unlock the volume.
- List, add and remove slots using the shared core. LUKS1 supports slots 0–7; LUKS2 supports slots 0–31, subject to header space. Adding without a slot selects a free slot.
- Additional LUKS2 slots use the create cipher profile's Argon2id costs. LUKS1 retains PBKDF2, with the corresponding profile's iteration time. Existing volume keys, ciphers and data remain intact.
- Keep password bytes on stdin. For addition, send existing and new credential bytes consecutively with explicit `--keyfile-size` and `--new-keyfile-size`; never put secrets in argv or temporary files.
- Authenticate removal with a credential for a surviving slot. Explicitly enable native passphrase verification: cryptsetup otherwise treats stdin as batch mode and can remove a slot without authentication.
- Refuse deletion of the last usable slot, including when other slots are unbound. Reject occupied, inactive and out-of-range slot selections.
- Keyslot management requires Linux Privileged mode; header operations on regular files run without elevation when accessible to the user.

## VeraCrypt Profiles

- Supported create ciphers map to VeraCrypt encryption names:
  - `aes` -> `AES`
  - `serpent` -> `Serpent`
  - `twofish` -> `Twofish`
- Hash is fixed: `SHA-512`
- Create arguments for the VeraCrypt console (DragonFly BSD uses [tcplay](#dragonfly-veracrypt-file-containers))
  - `-t`
  - `--create`
  - `--force`
  - `--volume-type=normal`
  - `--hash=SHA-512`
  - `--filesystem=none` on Linux. Format the decrypted storage separately. Btrfs is the default.
  - macOS defaults to exFAT for files. For exFAT and APFS, use
    `--filesystem=none` and run the native formatter as the login user on
    the verified decrypted virtual disk. VeraCrypt formats FAT32 directly.
    ZFS may require separate authorization for filesystem operations.
  - Native macOS XFS/Btrfs file containers use `--filesystem=none` followed by
    separately installed native formatters and the regular-file guardian route.
    Cipher/hash/PIM/keyfile profiles are unchanged. New roots are caller-owned
    0700; ordinary open preserves existing metadata. Apple/mapped/physical and
    read-only providers are not admitted by this route. See
    [the guardian contract](../../../lurker/native/macos/guardian-service.md).
  - `--random-source=/dev/urandom`
  - `--pim=0`
  - `-k ""` for password authentication, or `-k <keyfile>` with an empty password for keyfile-only authentication
- If a passphrase is supplied non-interactively, also add:
  - `--stdin`
  - `--non-interactive`
- File-backed create adds:
  - `--size=<MiB>M`
- Block-device create adds:
  - `--quick`
  - omit `--size`: VeraCrypt determines the full device size; `--size=max` can fail for device-hosted volumes.

### macOS VeraCrypt data partitions

- Native external GPT data partitions require `--force`, no file size, and the currently qualified exFAT filesystem. Reuse the fixed cipher/hash/PIM/credential profile and existing device `--quick` policy from `workflow.rs`; never silently substitute file-only filesystem adapters.
- The private engine and ancestor path must be administrator-controlled before its native core service can authorize device access. Frontend/helper remain in the login-user session. Native device ownership is restored after creation.
- Bind the selected partition UUID, offset/size, native node and parent model/transport/tree/hardware serial. Refuse whole/internal/system/mounted/reserved targets and existing APFS containers or system-role parents; recheck identity before operation. Virtual data partitions must match their owned backing image and attachment. Auto detects actual encrypted APFS data volumes instead of treating every `/dev` path as APFS.
- Physical VeraCrypt requires an administrator-controlled native macFUSE installation.

### DragonFly VeraCrypt file containers

- Select `veracrypt` explicitly for create. LUKS1 remains the native default. Auto open routes recognized LUKS signatures to cryptsetup and authenticates other regular files with the system `tcplay`.
- Create normal, fully initialized volumes with AES, Serpent, or Twofish in XTS mode, `SHA512-VC` (PBKDF2-HMAC-SHA-512, 500,000 iterations, PIM 0) and 512-byte sectors. The default is HAMMER2 with the `DATA` label. UFS1 is also available. Select FAT32 for exchange. Keep [ext4, NTFS and exFAT](FILESYSTEMS.md#experimental-paths) inactive on stable DragonFly BSD. The HAMMER2 and FAT32 profiles require at least 260 MiB. FAT32 uses clusters of at least 4 KiB and a 4 KiB-aligned data region. Imports must match the header profile and a recognized filesystem profile.
- Creation sizes each FAT explicitly to cover the data clusters and the two reserved entries. Imports must also have enough FAT entries for their declared data region.
- The core writes and syncs random data through the private staging file descriptor before vnode attachment. Native `tcplay` creates the VeraCrypt header on the attached device.
- Accept a nonempty password of up to 64 UTF-8 bytes or one nonempty binary keyfile. VeraCrypt uses up to the first 1 MiB of keyfile contents. Lurker handles prompts and uses the system `libtcplay` API for noninteractive operations.
- FAT32 assigns private, per-mount ownership to the authorized invoking user. New HAMMER2 filesystems store that user's ownership and mode `0700`. Close syncs the verified ciphertext file after filesystem and mapper teardown and before vnode detach. Refuse read-only VeraCrypt requests before vnode attachment when the native mapper cannot enforce write protection.

## VeraCrypt Authentication Decision

- Support either a password or one non-empty regular keyfile. Keyfile contents are binary and are passed to the native crypto tool without trimming or text conversion.
- Do not implement combined password-and-keyfile authentication in the CLI or desktop, for either create or mount, on Linux or macOS. This decision does not prohibit keyfile-only authentication or mandate password-only authentication.
- With combined authentication, both the password and the required keyfile contents are needed to unlock the container. Permanently losing either, without a recoverable copy, means losing access to the data; neither can substitute for the other.
- This is a deliberate practical choice: requiring both a password and a keyfile adds a second required credential to preserve and back up, increasing the risk of accidental loss of access. Omitting combined authentication is intentional, not an implementation backlog item.

## Linux Privileged VeraCrypt Password Transport

- Cipher, hash, PIM and KDF defaults remain as specified above.
- Mount/open uses `cryptsetup open --type tcrypt --veracrypt`.
- Supplied TCRYPT passphrases go directly through stdin with `--batch-mode`; do not use `--key-file -`, which mixes a TrueCrypt keyfile with the password.
- Supplied passwords cannot be empty or contain NUL or line breaks, because TCRYPT password input is line based. Keyfile-only authentication passes a pinned regular file through a procfs descriptor path with `--key-file` and an empty password as a newline on stdin.
- Mounting does not require the VeraCrypt binary. Creation still does.

## Opinionated Intent

- `aes` is the default.
- `serpent` is the heavier/slower paranoid option.
- `twofish` is the non-AES alternative with explicit open-time perf tuning.
- The user chooses only the cipher family. The rest of the crypto profile stays fixed.

## Linux Unprivileged VeraCrypt

- Same normal-volume AES/Serpent/Twofish, SHA-512, PIM 0, password-or-keyfile profiles as the privileged route. Full initialization; no quick-format file default.
- Create the VeraCrypt file with `--filesystem=none`, expose its decrypted image through the file-only userspace helper, then run the selected formatter on that regular FUSE file. Btrfs is the default. Verify the selected filesystem helper and formatter. Use only the [listed userspace filesystems](FILESYSTEMS.md#linux).
- Btrfs is mounted through the LKL filesystem helper with `compress=zstd`. New filesystem ownership belongs to the login user; existing container permissions are preserved.
- The userspace helper reads passwords from stdin with a newline terminator, in a UTF-8 locale. Preserve spaces and reject embedded NUL/newlines.
- Preserve internal write-protection and mount-state checks without exposing a selectable read-only mode. Ordinary mount chooses the eligible writable route, otherwise the available reader, without an additional warning, prompt or special notice.
- This route excludes physical devices, tags, custom PIM and hidden-volume controls.

## Sync Rules

When changing any create profile, update all of:

- `lurker/crates/lurker-core/src/workflow.rs`
- this file
- `README.md` if user-visible behavior changed

If cipher choices change, also update:

- `lurker/crates/lurker-core/src/model.rs`
- `lurker/crates/lurker-cli/src/cli.rs`
- `lurker/crates/lurker-desktop/src/logic.rs`
- `lurker/crates/lurker-desktop/ui/app-window.slint`

## Apple Encryption (macOS)

The desktop and CLI expose one method, **Apple Encryption** (`--method apple`).
The selected target determines which macOS tool handles encryption.

### Vault files

- Create defaults to `apple` on macOS; Linux defaults to `luks`.
- Native default: `hdiutil create -type UDIF -fs APFS -volname Lurker -encryption AES-256 -stdinpass`; explicit exFAT or FAT32 uses the same fixed crypto profile.
- NTFS and ZFS use the following profile from `workflow.rs`. The inactive ext4 adapter shares it. `hdiutil create -srcdevice <identified-zero-only-virtual-disk> -format UDRW -encryption AES-256 -stdinpass`, then authenticate the encrypted image and format its identified virtual device with native host tools. No existing plaintext or credentials enter the blank source. Filesystem drivers/tools are installed separately; native attachment, process/mount and ZFS GUID identities govern recovery and normal close. See [Apple filesystems](../../ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).
- Size is specified in MiB. File containers only, minimum 32 MiB for native defaults and 384 MiB for ext4/NTFS/ZFS. Password only; keyfiles are rejected.
- Encryption protects the virtual disk image; the selected inner filesystem is not separately encrypted. APFS remains the default.
- AES-256 is fixed. Reject Serpent/Twofish instead of silently ignoring the selected cipher.
- Open uses `hdiutil attach -stdinpass` with `-nomount` for `--no-mount`. Access restrictions follow the actual storage/driver capability rather than a user-selectable mode. Close and its unmount alias detach the image.
- macOS VeraCrypt retains the existing cipher names, SHA-512, PIM 0, password-or-keyfile authentication and full initialization. Its default inner filesystem is exFAT. Explicit APFS, FAT32, NTFS and ZFS use host drivers. The [ext4 and UFS2 writers](FILESYSTEMS.md#experimental-paths) remain experimental. Explicit XFS/Btrfs regular-file containers use the separately installed native guardian prerequisites described above; that route refuses Apple/mapped/physical and read-only providers and never selects the legacy VM transport.

### Devices

- Apple Encryption accepts a password and requires `--force`. Creating a vault erases the selected disk or partition. Omit `--size`, `--cipher` and `--filesystem`. The desktop shows **APFS (Encrypted)** as the only filesystem.
- Lurker checks the target before and after password entry. It rejects mounted targets, system media, disks with existing APFS containers and ambiguous devices. Whole disks must be physical. An owned plain disk image can supply a disposable partition for [native tests](../../TEST_SUITES/platforms/MACOS.md).
- Whole-disk creation prepares an unformatted GPT data partition. `diskutil apfs createContainer` initializes the partition. `addVolume -stdinpassphrase` creates an encrypted volume. Creation leaves it locked.
- Open unlocks and mounts one encrypted APFS data volume. Use `--no-mount` to unlock only. Close unmounts if needed and locks the volume. macOS also locks the volume on an external unmount.
