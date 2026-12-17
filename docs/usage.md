# Usage

[CLI action reference](#cli-action-reference) · [Installed CLI examples](#cli) · [Native command comparison](usage.html#disk)

See the [product support tables](../README.md), [environment setup](../DIRECTIVES/ENVIRONMENT_SETUP/README.md), [build and packaging](../DIRECTIVES/BUILD_AND_PACKAGING/README.md), and [test suites](../DIRECTIVES/TEST_SUITES/README.md).

## Repository layout

| Directory | Contents |
| --- | --- |
| [lurker/](../lurker/) | Rust workspace with [Cargo.toml](../lurker/Cargo.toml) and [Cargo.lock](../lurker/Cargo.lock) |
| [lurker/crates/](../lurker/crates/) | Shared Rust core, CLI, desktop helper and desktop application. `lurker/crates/lurker-desktop/ui/` contains the Slint theme, fonts and icons. |
| [assets/](../assets/) | Master artwork in `branding/`, design references in `design/`, README images in `readme/` and installer artwork in `linux/` and `macos/` |
| [lurker/native/](../lurker/native/) | OS-specific adapters, shared patches and headers in `shared/`, directory engines in `folder/` |
| [tools/](../tools/) | `lurker-env`, `lurker-build` and `lurker-test` share one private [site configuration](../tools/conf/site.toml.example) |
| [tools/common/](../tools/common/) | Shared SSH transport, site configuration, package formats and worker archive support |
| [tools/environment/](../tools/environment/) | Host preparation and prerequisite builders |
| [tools/build/](../tools/build/) | Source checks, private backends and packaging |
| [tools/qa/](../tools/qa/) | Package tests, [case descriptions](../tools/qa/cases/inventory.json), [fixtures](../tools/qa/fixtures/) and [templates](../tools/qa/templates/) |
| [tools/standalone/dragonfly/](../tools/standalone/dragonfly/) | [DragonFly development pilots](../DIRECTIVES/TEST_SUITES/platforms/DRAGONFLYBSD.md) that combine staged components with mount checks |
| `DIRECTIVES/` | Markdown instructions, specifications, open plans and roadmap |
| [docs/qa/](qa/) | Generated [test case inventory](qa/TEST_CASES.html) |
| [docs/research/](research/) | Engineering studies and inactive source and patch samples |

## Development tools

Use Python 3.11 or later with the dependencies in [tools/pyproject.toml](../tools/pyproject.toml).
Copy `tools/conf/site.toml.example` to `tools/conf/site.toml` and set the eleven SSH aliases.
All three tools use this private file by default. Use `--config PATH` to override it.
Run each launcher from the repository root. These commands show the available options without contacting any hosts.

```sh
python tools/environment/lurker_env.py --help
python tools/build/lurker_build.py --help
python tools/qa/lurker_test.py --help
```

The installed commands are `lurker-env`, `lurker-build` and `lurker-test`.
Each accepts the same arguments as its checkout launcher. Setup prepares the hosts.
Build produces the packages. QA accepts existing packages and can test them repeatedly.
Use `lurker-build validate` for [source checks](../DIRECTIVES/BUILD_AND_PACKAGING/CHECKS.md#source-validation) on the configured hosts.

For Python imports from the checkout, set `PYTHONPATH=tools/common/src`.
Each tool has its own `src/` and `tests/`. The shared package loads the other
source directories from the checkout and combines them in one installed wheel.

## Current Products

### CLI

```text
lurker create [--type TYPE] [--cipher CIPHER] <file> <size-gb> [-F|--force]
lurker create [--type TYPE] [--cipher CIPHER] <block-device> [-F|--force]
lurker mount [--type TYPE] [-t TAG] <source> <mountpoint>
lurker unmount [--type TYPE] [-t TAG] <target>
```

Mount and unmount are single actions, with no RO/RW selector or `--readonly`
option. Mount uses writable access where the filesystem and driver support it.
Reader-only access or unavailable creation is a degraded capability, not a
completed create-and-write workflow.

File-container creation and privileged Linux device creation accept
`--filesystem NAME`. Names are `ext4`,
`btrfs`, `xfs`, `apfs`, `ufs1`, `ufs2`, `hammer2`, `ntfs`, `exfat`, and `zfs`;
availability depends on the OS, encryption route and installed formatter/mount
driver. Unsupported combinations fail explicitly. Omit the option to retain
the native default. Mounting detects the existing inner filesystem; it does
not reformat it. Native APFS encryption remains APFS-only, and directory
encryption engines do not take a filesystem selection. External macOS APFS
data partitions may explicitly select `--filesystem apfs`.

For example, on a Linux host with the required ext4 tools:

```sh
lurker create --type luks --filesystem ext4 ./vault.img 1
lurker mount ./vault.img /mnt/vault
lurker unmount /mnt/vault
```

From the repository root, build the CLI and show its help.

```bash
cargo build --manifest-path lurker/Cargo.toml --locked --release -p lurker-cli
./lurker/target/release/lurker help
```

Install the Rust CLI alone (native/private backend dependencies remain required):

```bash
install -m 755 ./lurker/target/release/lurker /usr/local/bin/lurker
```

Linux examples:

```bash
./lurker/target/release/lurker create ./vault.img 4
./lurker/target/release/lurker create --cipher serpent ./vault-serpent.img 4
./lurker/target/release/lurker create --cipher twofish /dev/sdb1 --force
./lurker/target/release/lurker create --type veracrypt --cipher serpent ./vault.hc 4
./lurker/target/release/lurker createvc --cipher twofish /dev/sdc1 --force
./lurker/target/release/lurker mount ./vault.img /mnt/vault
./lurker/target/release/lurker unmount /mnt/vault
```

### Encrypt and decrypt individual files

Use `encrypt` and `decrypt` as your normal login user. Specify `--type age`,
`--type gnupg`, or `--type openssl` and provide an input and an output path.
Use `--force` to replace an existing regular output file after success.

```sh
lurker encrypt --type age --passphrase report.pdf report.pdf.age
lurker decrypt --type age --passphrase report.pdf.age restored.pdf
lurker keys --type gnupg
lurker encrypt --type gnupg --public-key Alice.asc report.pdf report.pdf.gpg
lurker decrypt --type gnupg report.pdf.gpg restored.pdf
lurker encrypt --type openssl --public-key Alice.crt report.pdf report.pdf.cms
lurker decrypt --type openssl --private-key Alice.key --certificate Alice.crt report.pdf.cms restored.pdf
```

Each example assumes a fresh output path. Repeat `--public-key` for multiple
recipients. For age, use public recipient files and a matching `--private-key`
identity file, or use `--passphrase` for both operations. GnuPG accepts a local
key fingerprint or an exported public key file. It uses `--key-file` to read
the first line of a passphrase file. GnuPG and OpenSSL CMS can add multiple
credential types during encryption. Any one matching credential opens the file.
For OpenSSL CMS, `--key-file` supplies a 256-bit AES key as 32 raw bytes or 64
hex digits. `--passphrase` prompts for the shared passphrase.

Age is built into the CLI. GnuPG requires an installed `gpg`. OpenSSL CMS
requires installed OpenSSL and uses its matching `libcrypto` for shared AES
keys and passphrases. See the [file tool prerequisites](../DIRECTIVES/ENVIRONMENT_SETUP/FILE_TOOLS.md).

For opt-in session and shutdown integration, see [host shutdown setup](../DIRECTIVES/ENVIRONMENT_SETUP/SHUTDOWN.md).

### Desktop App

The desktop app is intentionally simple for now:

- one main window
- create / mount / unmount tabs
- active volumes from the shared backend discovery
- backend choices and create defaults from the approved OS matrix
- file, directory and Linux physical-device targets, with backend-specific fields
- status and errors in the application
- built-in zoom controls for larger displays
- Linux Privileged / Unprivileged selector; unprivileged mode handles VeraCrypt files and directory engines without administrator prompts

It uses:

- `lurker-core` for all shared logic
- `lurker-helper` for desktop operations; native operations authorize when required, while portable directory engines run as the login user
- Slint + winit + software renderer for the GUI shell

See the [build and packaging guide](../DIRECTIVES/BUILD_AND_PACKAGING/README.md).

## Linux Without Administrator Prompts

Choose **Unprivileged** in the desktop header. It supports VeraCrypt file containers with AES, Serpent or Twofish, the same SHA-512/PIM defaults, and Btrfs with zstd compression. LUKS and physical devices remain available under **Privileged**. Both modes' volumes appear in Manage; unprivileged sessions keep their original mode when unmounted.

The CLI exposes the same route:

```bash
./lurker/target/release/lurker create --unprivileged ./vault.hc 1
./lurker/target/release/lurker mount --unprivileged ./vault.hc ~/Lurker-mount
./lurker/target/release/lurker unmount --unprivileged ~/Lurker-mount
```

Mount points must be empty. A missing final directory is created when its parent exists. New containers belong to your user. Existing containers preserve their permissions. Standard user FUSE support, including access to `/dev/fuse` and the installed `fusermount3` helper, is required; that system helper performs the restricted FUSE mount without prompting for administrator credentials.

Native userspace components require transport protocol 4. It keeps an exclusive
source-inode lock to prevent duplicate kernel/userspace attachment and forwards
filesystem writeback barriers to the encrypted backing file. Close active
sessions before upgrading the Rust helper and native components together.
For kernel operations on unreadable root-owned images, run the CLI as root;
the source-inode guard must open the image before permitting attachment.

This mode is experimental. It supports ordinary file access rather than kernel Btrfs management ioctls such as snapshots or scrub. See `docs/research/linux-userspace.md` for architecture, supported filesystems, recovery, and tests. macOS keeps its existing native workflows.

## Directory and native BSD CLI backends

```bash
lurker create --type gocryptfs ./encrypted-profile
lurker mount ./encrypted-profile ./profile-mount
lurker unmount ./profile-mount
```

Directory create takes no size, `--cipher` or replacement flag. Select `cryfs`,
`cryptomator` or FreeBSD `pefs` in the same form where the approved matrix allows
it. Packaged gocryptfs, CryFS and Cryptomator on macOS require separately
installed FUSE-T with its File System Extensions entry enabled in System
Settings. Install FUSE-T 1.2.9 for the full bundle, which uses its versioned
gocryptfs helper. [macOS requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)

FreeBSD can use privately packaged stable CryFS 1.0.3 with the host's FUSE
facilities. It runs as the login user.

FreeBSD/amd64 Cryptomator uses a private Java runtime and the separately
installed native FUSE3 library and fusefs module. Run it as the login user.
Normal close preserves a busy vault; close its consumers and retry. Install
the helper and desktop from the same candidate: explicit Cryptomator and Auto
requests require the helper's managed-close capability.

OpenBSD can use privately packaged stable CryFS with base FUSE. Run CLI
create/mount/unmount through administrator authorization while preserving the
invoking account; the desktop uses its trusted helper. Use a private directory
owned by that account for both the new vault's parent and the mountpoint's
parent. CryFS takes a passphrase, without a size, keyfile or alternate cipher.
See the [OpenBSD profile](../DIRECTIVES/TEST_SUITES/platforms/OPENBSD.md) for applicable filesystems.

Native BSD defaults are GELI/UFS (FreeBSD), CGD/FFSv2 (NetBSD), softraid CRYPTO/FFS
(OpenBSD), and LUKS1/UFS (DragonFly). Native containers take `<file> <size-gb>` and
administrator authorization. NetBSD CGD also accepts GPT data partitions.
Keep NetBSD `.cgdparams` and PEFS `.pefs.conf`/`.pefs.db` metadata with their
encrypted data. OpenBSD CRYPTO and RAID1C refuse read-only attachment.


On NetBSD, identify the intended GPT wedge before using destructive creation:

```sh
sudo lurker create --type cgd --filesystem ufs2 /dev/dkN --force
sudo lurker mount --type cgd /dev/dkN /mnt/vault
sudo lurker unmount /mnt/vault
```

Physical CGD recovery parameters live in
`/var/db/lurker-cgd/<GPT-partition-UUID>.cgdparams`. Back up that mandatory file
with the encrypted partition. Wedge numbers can change after reboot; Lurker
finds the parameters from the current wedge's checked GPT UUID. Existing
parameters are never overwritten during create, even with `--force`; preserve
them before deliberately reusing a partition UUID.

For a new FreeBSD GELI image, plan for the full requested size on the backing
filesystem. Lurker reserves and syncs that space before formatting when the
filesystem supports native preallocation. On filesystems that decline
preallocation, new images use sparse files.

FreeBSD Btrfs and XFS selections require separately installed native formatters
and `/usr/local/sbin/lklfuse-host-guardian` with guardian marker5. New GELI
containers or data partitions with either explicit filesystem use 512-byte
encrypted sectors. Other GELI selections retain 4096-byte sectors and the same
AES-XTS/password profile. Existing volumes keep their geometry. See the [FreeBSD host requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md).

DragonFly uses the stock `dm_target_linear` module. Unlock accepts the
DragonFly LUKS1 cipher and keyslot profiles in
`DIRECTIVES/SPECS/CATALOGS/VAULTS.md` and uses a private metadata copy during each
session. Preserve the complete original container as usual.

### DragonFly BSD VeraCrypt file containers

Packages built with the DragonFly VeraCrypt candidate include `lurker-tcplay`.
Use the native administrator authorization path for these operations.

```bash
lurker create --type veracrypt --cipher aes ./vault.hc 1
mkdir ./vault-mount
lurker mount ./vault.hc ./vault-mount
lurker list
lurker unmount ./vault-mount
```

New DragonFly VeraCrypt files use HAMMER2 with the `DATA` label. The filesystem
root stores the invoking user's ownership and private permissions. Mount
detects the filesystem after authenticating the container. To reclaim space
after deleting files from a full HAMMER2 vault, run `hammer2 bulkfree` twice as
an administrator with the mounted vault as the path.

For exchange with VeraCrypt on another OS, select `--filesystem fat32` or
choose **FAT32 for exchange** in the desktop create form. Use a normal file container with
AES, Serpent, or Twofish, SHA-512, PIM 0, and FAT32 with clusters of at least
4 KiB and a 4 KiB-aligned data region. The minimum create size is 260 MiB. Use either a password of up to 64 UTF-8 bytes or `--key-file FILE`.
FAT32 allows files up to 4 GiB minus one byte. Its ownership and permissions
come from each mount and apply to the invoking user. On DragonFly 6.4.2, use
portable ASCII filenames. Native FAT32 rejects directory `fsync` and lacks the
locking SQLite needs. On DragonFly 6.4.2, abrupt power loss can lose writes
after `fsync` reports success on either filesystem. The DragonFly 6.4.2 native mapper cannot enforce a read-only mapping.

When a sparse HAMMER2 container's backing UFS runs out of space, writes can
still report success and close can stall. Free space on the filesystem that
holds the container, let any pending close finish, then retry close as needed.

Close a busy mount after stopping its users. If an operation is interrupted,
retry `lurker unmount` by source or mountpoint to let Lurker check and release
the journaled resources. After an interrupted create, close by the original
destination and inspect the staging path reported by Lurker. Keep the original
image and use the native filesystem recovery tools on a verified copy.

OpenBSD RAID1C is an explicit two-file mirror. Size is per member.

```bash
lurker create --type raid1c --member ./mirror-b.img ./mirror-a.img 1
mkdir ./mirror-mount
lurker mount --type raid1c --member ./mirror-b.img ./mirror-a.img ./mirror-mount
lurker unmount ./mirror-mount
```

Keep both members and the `.raid1c.json` descriptor. To unlock an existing
array with only one surviving member, use
`lurker mount --type raid1c --degraded ./mirror-a.img ./mirror-mount`.
RAID1C uses a password and refuses forced replacement of existing files.

## macOS Drag-and-Drop Installer

Open `dist/Lurker-0.1.0-macos-arm64.dmg` on Apple Silicon (or the `x86_64` DMG when built on Intel), then drag **Lurker.app** onto **Applications** and eject the image. The app bundles its CLI, helper, selected private backends, fonts, icons and UI resources. No `.pkg`, terminal installation, or separately installed Lurker CLI is needed.

The installer opens an 800-point-wide Finder window with an illustrated Retina background, fixed app/Applications icon positions, and hidden supporting files. Its saved Finder settings are authored directly, so building does not require Finder automation or changing system preferences.

The script builds the architecture of the current Rust toolchain, derives the minimum macOS version from the binaries, verifies the bundle signature and disk-image checksum, and writes a `.sha256` checksum next to the DMG. Apple encryption uses built-in system tools. The private VeraCrypt backend is bundled; its matching FUSE runtime remains a separately installed prerequisite. Optional directory backends include their private runtimes; a system Java or Go installation is not required. See the [macOS packaging guide](../DIRECTIVES/BUILD_AND_PACKAGING/packaging/macos-backends.md).

Local builds are ad-hoc signed and are not Apple-notarized. Distribution signing can use `CODESIGN_IDENTITY`, but notarization is a separate release step requiring a Developer ID distribution certificate and Apple credentials. See https://developer.apple.com/developer-id/.

## macOS Containers

The macOS backend implementations are:

- **Apple Encryption** (default): an AES-256 encrypted, read/write `.dmg` virtual disk with APFS inside. Encryption protects the disk image, not individual files or the host filesystem. This uses Apple DiskImages encryption, not system FileVault.
- **APFS (Encrypted)** (`--type apfs`): a plain disk image containing a natively encrypted APFS volume, or an unmounted external data partition initialized with `--force`. Password only. APFS unlock/lock uses `diskutil`; physical disks remain unqualified.
- **VeraCrypt**: a normal file container with AES, Serpent, or Twofish, SHA-512, and an exFAT filesystem inside.

Apple encryption uses the built-in `/usr/bin/hdiutil`. VeraCrypt unmount uses `/usr/sbin/diskutil` to reject busy filesystems. The packaged private VeraCrypt backend uses separately installed macFUSE with its kernel extension approved. Directory vaults use local FUSE-T/FSKit. For a source build, stage the private backend with `tools/build/packaging/build-macos-backends.py`.

Build and install the same binaries as above. Keep `lurker-helper` next to `lurker-desktop`. On macOS the helper runs in the login user session; Linux pkexec/sudo escalation is not used.

```bash
lurker create ./vault.dmg 4
lurker create --type apple ./apple-vault.dmg 4
lurker create --type veracrypt --cipher serpent ./vault.hc 4
mkdir -p "$HOME/vault-mount"
lurker mount ./vault.dmg "$HOME/vault-mount"
lurker unmount "$HOME/vault-mount"
```

macOS create supports regular files only (minimum 32 MiB). Mount points must be empty; the final directory is created by the native tool if it is missing and its parent exists. It refuses physical disks, partitions, symlink targets, and overwriting an attached container. `--force` can replace an existing unmounted regular file only after creation succeeds. Apple images accept only `--cipher aes`, which selects AES-256. Passphrases are passed through stdin, never command arguments; spaces are preserved and embedded NUL/newline characters are rejected.

The desktop offers Apple Encryption and VeraCrypt on macOS, uses the same create/mount/unmount flows with no RO/RW selector. Its active list includes the current user's encrypted Apple disk images and VeraCrypt volumes, including containers mounted outside Lurker. Unmount accepts the container file, mountpoint, or its virtual device and detaches that one container. Tags remain Linux LUKS-only.

Existing Linux LUKS containers require Linux. Existing Linux VeraCrypt containers created by Lurker contain Btrfs, which macOS cannot mount natively. New macOS VeraCrypt containers use exFAT; Linux can read them with VeraCrypt. Apple disk images require macOS.

Native tool limitations are returned as errors and never justify replacing a previous container. During native testing, macOS rejected creating an encrypted APFS image directly on a mounted exFAT disk-image host; mounting an existing encrypted image from that host succeeded. Create on a supported host filesystem and copy the closed container if this native error occurs.

Apple disk-image background: https://support.apple.com/guide/disk-utility/create-a-disk-image-dskutl11888/mac

VeraCrypt command reference: https://veracrypt.io/en/Command%20Line%20Usage%20for%20Unix.html

## Notes

- `create` defaults to `luks` on Linux and `apple` on macOS. Use `--type veracrypt` or `createvc` for VeraCrypt creation.
- `create` defaults to `--cipher aes`. The only supported single-cipher create profiles are `aes`, `serpent`, and `twofish`.
- The create profiles are intentionally hardcoded and opinionated. They are defined in the code, not in an external config file.
- AES uses the updated LUKS2 + Argon2id profile from `VAULTS.md`.
- Serpent uses the heavier Argon2id profile from `VAULTS.md`.
- Twofish uses the `VAULTS.md` sector-size tuning and automatically applies the documented open-time perf flags when a Twofish LUKS header is detected.
- VeraCrypt create supports the same three single-cipher choices and keeps `SHA-512` fixed. Device creation uses the full device size detected by VeraCrypt, with quick format.
- On Linux, `mount` recognizes LUKS metadata first; other sources are authenticated as VeraCrypt when opening. Encrypted VeraCrypt headers cannot be identified without the unlock credential. `unmount` reads the active mapper type. Use `--type` to pin the format.
- Privileged Linux VeraCrypt mounts use `cryptsetup --type tcrypt --veracrypt`, with the same `lurker_*` mapper naming, active-volume listing, filesystem handling, and cleanup as LUKS. Unprivileged mode uses the file-only userspace helpers.
- VeraCrypt supports normal volumes with either a password or one keyfile, using the default PIM. Password and keyfile together are deliberately unsupported. Hidden-volume controls and custom PIM are not exposed.
- Supplied passwords cannot be empty or contain NUL or line breaks. Leading/trailing spaces and Unicode are preserved. VeraCrypt keyfile-only authentication uses an empty native password internally.
- `-t TAG` is supported for LUKS source-path mount/unmount.
- VeraCrypt tags are still unsupported.
- Btrfs volumes are mounted with `compress=zstd`.
- File-backed create uses same-directory temporary files, atomic publication without overwriting unless forced, and atomic replacement when forced.
- The desktop app offers passphrase or keyfile authentication for LUKS and VeraCrypt. The Generate button uses the same passphrase generator as the CLI. Confirm the passphrase before creation. Linux Privileged mode also offers a LUKS keys screen to list, add and remove independent credentials.
- The desktop app does not call the CLI binary. It talks to `lurker-helper` over a local stdin/stdout JSON contract.
- The CLI supports interactive terminal prompting; macOS create also confirms the passphrase. Passphrases are passed to crypto tools through terminal input or stdin, never command-line arguments.
- New Linux/BSD containers and recovery metadata belong to the user who authorized creation. Newly formatted filesystem roots use that user's ownership and private permissions, so ordinary applications can write after mounting. Existing filesystem owners and permissions remain unchanged when unlocked.

### Credentials and LUKS keyslots

Both generators use 32 random bytes and require no `--type` option.

- `lurker generate-passphrase` prints a 43-character, URL-safe Base64 password without padding.
- `lurker generate-keyfile FILE` writes the raw bytes to a new private file and refuses to overwrite an existing path.

OpenSSL CMS accepts the binary file as an AES-256 wrapping key. For GnuPG, use a text passphrase file. GnuPG reads only the first line.

`create` and `mount` accept `--key-file FILE` for LUKS, VeraCrypt, FreeBSD GELI and PEFS. Select an existing, non-empty regular file; its binary contents are used without trimming or text conversion. Without this option, the CLI prompts for a password. Apple disk images retain password authentication.

```bash
lurker create --type luks --key-file ./vault.key ./vault.img 4
lurker createvc --key-file ./vault.key ./vault.hc 4
lurker mount --key-file ./vault.key ./vault.hc /mnt/vault
```

On Linux, manage independent LUKS credentials with `keyslots`, `add-key`, and `remove-key`. LUKS1 has slots 0–7; LUKS2 has up to 32 slots, numbered 0–31, subject to header space. Each enrolled password or keyfile unlocks independently.

```bash
lurker keyslots ./vault.img
lurker add-key ./vault.img --new-key-file ./backup.key  # existing password is prompted
lurker add-key ./vault.img --key-file ./backup.key     # new password is prompted and confirmed
lurker add-key ./vault.img --key-file ./backup.key --new-key-file ./second.key
lurker remove-key ./vault.img --slot 1 --key-file ./second.key
```

`add-key --slot N` selects a free slot explicitly; omitting it lets cryptsetup choose. Existing slots are never overwritten. `remove-key` requires a credential for a slot you are keeping and refuses to remove the last usable slot. Slot management uses Linux Privileged mode; accessible regular-file headers can be managed by the CLI without elevation or mounting.

VeraCrypt keyfiles are an alternative to a password, not an independent backup slot: a container created with a keyfile requires that keyfile's contents. Lurker does not combine a password with a VeraCrypt keyfile.

### Native APFS vaults on macOS

```bash
lurker create --type apfs ./native-apfs.dmg 1
lurker mount --type apfs ./native-apfs.dmg ~/vault-mount
lurker unmount ~/vault-mount
```

Auto detection supports these vaults. The outer image attaches without credentials while the inner APFS volume remains locked. Creation on a selected external data partition requires `--force` and erases that partition. Whole disks and internal disks are refused. Physical-hardware qualification remains pending.

## CLI action reference

**38 public actions · 37 main and 1 additional.** The CLI specification uses `--method` and camelCase subcommands. The [installed CLI examples](#cli) show the current release syntax, including `--type` and hyphenated commands. Run `lurker help` to check availability in your build.

[Actions by group](actions.md#main-actions) · [Main actions](#1-main-actions) · [Main methods](#2-main-actions-by-encryption-method) · [Additional actions](#3-additional-actions) · [Additional methods](#4-additional-actions-by-encryption-method) · [Removed actions](#5-removed-actions)

✓ means at least one method applies. → points to the action an alias runs. — means none. Value estimates user benefit. Coverage depends on the host and provider.

### 1. Main actions

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `create` | ✓ | ✓ | — | Critical | Initialize encrypted storage |
| `open` | ✓ | — | — | High | Unlock without mounting |
| `close` | ✓ | — | — | Critical | Unmount if needed, then lock |
| `mount` | ✓ | ✓ | — | Critical | Expose a plaintext view |
| `unmount` | ✓ | ✓ | — | Critical | Unmount and lock |
| `encrypt` | → create | → create | ✓ | Critical | Create encrypted storage or encrypt a file |
| `decrypt` | → mount | → mount | ✓ | Critical | Mount encrypted storage or decrypt a file |
| `suspend` | ✓ | — | — | Medium | Block I/O and evict keys |
| `resume` | ✓ | — | — | Medium | Reauthenticate and resume I/O |
| `resize` | ✓ | — | — | High | Change storage capacity |
| `convert` | ✓ | ✓ | — | Medium | Change storage format or version |
| `enableEncryption` | ✓ | — | — | High | Encrypt existing storage in place |
| `disableEncryption` | ✓ | — | — | High | Remove encryption from existing storage |
| `replaceEncryption` | ✓ | — | — | High | Rotate the LUKS volume key in place |
| `migrateEncryption` | ✓ | ✓ | — | High | Migrate between encryption methods |
| `sessionList` | ✓ | ✓ | — | High | List active sessions |
| `sessionStatus` | ✓ | ✓ | — | High | Show one session |
| `sessionClose` | ✓ | ✓ | — | High | Close a session at shutdown |
| `addKey` | ✓ | — | — | High | Enroll a new credential |
| `removeKey` | ✓ | — | — | High | Remove a slot, preserving access |
| `changeKey` | ✓ | ✓ | ✓ | High | Replace or upgrade a credential |
| `testKey` | ✓ | ✓ | — | High | Authenticate without opening a session |
| `generatePassphrase` | ✓ | ✓ | ✓ | Medium | Generate a random password |
| `generateKeyFile` | ✓ | ✓ | ✓ | High | Write 32 random bytes to a new file |
| `generateKeyPair` | — | — | ✓ | High | Generate an asymmetric key pair |
| `metadataDump` | ✓ | ✓ | ✓ | High | Read metadata and keyslots |
| `metadataBackup` | ✓ | ✓ | — | Critical | Save recovery metadata only |
| `metadataRestore` | ✓ | ✓ | — | Critical | Restore metadata to closed storage |
| `metadataRepair` | ✓ | — | — | Critical | Fix LUKS header or reencryption metadata |
| `recipientList` | — | — | ✓ | High | List public encryption keys |
| `recipientExport` | — | — | ✓ | High | Export public recipient material |
| `recipientSet` | — | — | ✓ | High | Re-encrypt for selected recipients |
| `signatureCreate` | — | — | ✓ | High | Create a detached signature |
| `signatureVerify` | — | — | ✓ | High | Verify the expected signer |
| `methodList` | ✓ | ✓ | ✓ | High | Show methods and capabilities |
| `methodBenchmark` | ✓ | ✓ | ✓ | High | Compare encryption performance |
| `check` | ✓ | ✓ | ✓ | High | Validate integrity, backups or keys |

- For vaults and directories, `encrypt` runs `create` with the same options and overwrite rules. It initializes empty storage. Use `enableEncryption` to encrypt existing data in place on LUKS2 or APFS.
- For vaults and directories, `decrypt` runs `mount` with `SOURCE MOUNTPOINT`. The source stays encrypted. Use `unmount` to end access. To unlock a vault without mounting, use `open`.
- For individual files, `encrypt` and `decrypt` take `INPUT OUTPUT` and write a separate file. If `decrypt` cannot distinguish a file from a vault or directory, specify `--method`.
- [`convert`](usage.html#vault-convert) changes a compatible LUKS header in place or writes a new Apple disk image. Use [`convert DIRECTORY --upgrade`](usage.html#directory-convert) to upgrade a closed CryFS or Cryptomator directory.
- `close` refuses busy storage by default. `--force` requests a native forced close where supported. Unsaved writes can be lost.
- Save a binary copy of the original header before running `metadataRepair`. It can fix certain metadata errors but cannot reconstruct destroyed key material. Use `metadataRestore` to restore a known-good backup.
- `generateKeyFile` and `generatePassphrase` need no method. `generateKeyPair` requires `--method age|gnupg|openssl`. CMS recipients also need a matching X.509 certificate.

### 2. Main actions by encryption method

LUKS covers LUKS1 and LUKS2. VC = VeraCrypt · DMG = Apple disk image · CRYPTO and RAID1C = OpenBSD softraid · CMS = OpenSSL CMS.

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `create` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `open` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `close` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `mount` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `unmount` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `encrypt` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `decrypt` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `suspend` | LUKS, GELI | — | — |
| `resume` | LUKS, GELI | — | — |
| `resize` | LUKS, DMG, GELI | — | — |
| `convert` | LUKS, DMG | CryFS, Cryptomator³ | — |
| `enableEncryption` | LUKS2, APFS | — | — |
| `disableEncryption` | LUKS2, APFS | — | — |
| `replaceEncryption` | LUKS | — | — |
| `migrateEncryption` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `sessionList` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `sessionStatus` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `sessionClose` | LUKS, VC, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `addKey` | LUKS, GELI | — | — |
| `removeKey` | LUKS, GELI | — | — |
| `changeKey` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, Cryptomator³ | age, GnuPG, CMS |
| `testKey` | LUKS, VC (tcplay), APFS, GELI | PEFS | — |
| `generatePassphrase` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `generateKeyFile` | LUKS, VC, GELI | PEFS | CMS |
| `generateKeyPair` | — | — | age, GnuPG, CMS |
| `metadataDump` | LUKS, VC¹, DMG, APFS, GELI, CGD² | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `metadataBackup` | LUKS, VC, GELI, CGD, RAID1C⁴ | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRestore` | LUKS, VC, GELI, CGD, RAID1C⁴ | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRepair` | LUKS | — | — |
| `recipientList` | — | — | GnuPG |
| `recipientExport` | — | — | age, GnuPG, CMS |
| `recipientSet` | — | — | age, GnuPG, CMS |
| `signatureCreate` | — | — | GnuPG, CMS |
| `signatureVerify` | — | — | GnuPG, CMS |
| `methodList` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `methodBenchmark` | LUKS, VC, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `check` | LUKS, VC, DMG, GELI, CGD, RAID1C⁴ | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |

¹ Active volume or tcplay. ² Original CGD parameters. ³ Requires Cryptomator library integration. ⁴ RAID1C recovery descriptor only.

[`enableEncryption`](usage.html#vault-enableEncryption) and [`disableEncryption`](usage.html#vault-disableEncryption) change existing storage in place. LUKS2 uses `cryptsetup reencrypt --encrypt` or `--decrypt`. APFS uses `diskutil apfs encryptVolume` or `decryptVolume`. [`replaceEncryption`](usage.html#vault-replaceEncryption) uses `cryptsetup reencrypt` to rotate the volume key on LUKS1 or LUKS2. `migrateEncryption` copies data to a new [vault](usage.html#vault-migrateEncryption) or [directory](usage.html#directory-migrateEncryption) using the selected encryption method, verifies the copy and leaves the source intact.

[`changeKey --private-key`](usage.html#file-changeKey) sets or changes the passphrase protecting a private key. For age and OpenSSL, use `--output` to write a new protected file. GnuPG updates the keyring entry selected by fingerprint.

`check` covers backup validation, supported image checksums, gocryptfs integrity scans and file or key checks as applicable. Metadata backups exclude payloads. `sessionClose` targets Linux and BSD. `methodBenchmark` measures Lurker workflows across methods.

### 3. Additional actions

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `addRecipient` | — | — | ✓ | Medium | Add a recipient without rewriting the payload |

### 4. Additional actions by encryption method

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `addRecipient` | — | — | GnuPG |

`addRecipient` retains the content key and requires a GnuPG message with only public-key recipients. `recipientSet` uses a fresh key for a new copy. Earlier copies remain readable with the original credentials.

### 5. Removed actions

#### Consolidated into other actions (7)

| Action | Methods | Replacement |
| --- | --- | --- |
| `protectKey` | age, GnuPG, CMS | `changeKey --private-key` |
| `upgrade` | CryFS, Cryptomator³ | `convert DIRECTORY --upgrade` |
| `upgradeKey` | LUKS2 | `changeKey --upgrade-kdf` |
| `resetPassword` | gocryptfs, Cryptomator³ | `changeKey --recovery-key` |
| `checkBackup` | Methods supporting `metadataBackup` | `check --backup` |
| `checkRecipient` | age, GnuPG, CMS | `check --recipient` |
| `checkKey` | age, GnuPG, CMS | `check --private-key` |

#### Excluded from the CLI (7)

| Action | Methods | Reason |
| --- | --- | --- |
| `replaceMember` | RAID1C | RAID administration |
| `importKey` | GnuPG | Keyring administration |
| `exportRecoveryKey` | Cryptomator | Provider-specific recovery |
| `translatePath` | gocryptfs | Filename diagnostics |
| `setLabel` | LUKS2 | Volume label management |
| `selfTest` | VeraCrypt | Provider-specific diagnostics |
| `compact` | Apple sparse images | Lurker creates fixed-size images |

## License

This project is licensed under the GNU General Public License v3.0 only. See [LICENSE](../LICENSE).
