# Usage

[CLI action reference](#cli-action-reference) · [Installed CLI examples](#cli) · [Native command comparison](usage.html#disk)

See the [product support tables](../README.md), [environment setup](../DIRECTIVES/ENVIRONMENT_SETUP/README.md), [build and packaging](../DIRECTIVES/BUILD_AND_PACKAGING/README.md), and [test suites](../DIRECTIVES/TEST_SUITES/README.md).

## Installation requirements

Install the Lurker binary for your OS release and architecture. Keep
that stable release up to date. On a rolling distribution, use current
stable packages. The [support catalog](../DIRECTIVES/SPECS/CATALOGS/README.md)
lists the methods and filesystems available on each target.

| What you want to use | What you need |
| --- | --- |
| age, VeraCrypt or a portable directory engine | Lurker includes age and the private engines selected for your platform. No separate age or VeraCrypt installation is required. |
| LUKS, Apple disk images, APFS Encrypted or native BSD encryption | Use the stable tools supported by your OS. Linux needs cryptsetup. FreeBSD PEFS needs the utility and module from the same matching package. |
| GnuPG or OpenSSL CMS | Install the corresponding supported tool if it is missing. CMS needs OpenSSL 3 or newer and its matching libcrypto. |
| An additional filesystem | Prefer your OS's official stable formatter and driver packages. Check the [filesystem requirements](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md) for any separate helper or extension. |

The encryption engine unlocks a vault. Your system also needs a way to
mount the filesystem inside it. For example, Linux OpenZFS needs tools
and a module compatible with your distribution kernel. If that combination
is unavailable, choose another supported filesystem for a new vault.
Keep existing volumes intact.

You may need to enable user mounts, load a packaged module or update
`mkinitcpio` hooks. Approving macFUSE may require selecting Reduced
Security in macOS Recovery. Keep the stable system kernel. Lurker
excludes custom kernel patches and commercial or trial filesystem drivers.

An [experimental filesystem](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths)
can run on the same stable OS. Check your release for the supported
operations, known limits and required packages. If the OS or upstream
does not supply a needed extension, look for it in the Lurker release.
A build recipe alone does not mean the feature is available. After a
kernel update, check that any required module still matches before use.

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
| [tools/standalone/dragonfly/](../tools/standalone/dragonfly/) | [Inactive DragonFly directory pilots](../DIRECTIVES/TEST_SUITES/platforms/DRAGONFLYBSD.md) that combine staged components with mount checks |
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

Use `lurker help` for the ten groups and `lurker ACTION --help` for the syntax of one action. `lurker methodList --json` reports dependencies on the current host. A listed method may require additional tools, filesystem support or authorization for a specific task.

```sh
lurker create vault.img --size 4GiB
mkdir vault
lurker mount vault.img vault
lurker sessionStatus vault
lurker unmount vault
lurker open vault.img
lurker sessionList
lurker close vault.img
```

| Action | Initial state | Result |
| --- | --- | --- |
| `open` | Closed | Unlocked without a filesystem mount |
| `close` | Unlocked or mounted | Unmount if necessary, then lock |
| `mount` | Closed | Mounted |
| `unmount` | Mounted | Unmounted and locked |

Close refuses busy storage by default. `close --force` requests a forced close on supported backends and can lose unsaved writes. Use `sessionClose --method METHOD ABSOLUTE_SOURCE` for shutdown hooks on Linux and BSD with the existing authority of the session owner.

Choose `--method` to select a format. Files require a binary size such as `512MiB`. Device creation uses the entire selected device or partition, requires `--force` and destroys existing data. Directory creation takes no size. Use `--cipher aes|serpent|twofish` for LUKS or VeraCrypt and `--filesystem NAME` on platforms that offer a choice. Mount access follows the filesystem and driver. Choose an empty mountpoint.

For vaults and directories `encrypt` initializes storage and `decrypt` mounts it. Neither operation converts existing plaintext files in place. To migrate data, use `migrateEncryption SOURCE DESTINATION --method METHOD` with a fresh destination. The copy handles regular files and directories and verifies their contents. It refuses symlinks and special files.

### Encrypt and decrypt individual files

```sh
lurker encrypt --method age --passphrase report.pdf report.age
lurker decrypt --method age --passphrase report.age restored.pdf
lurker generateKeyPair --method age --output identity.txt
lurker recipientExport --method age --private-key identity.txt --output recipient.txt
lurker encrypt --method age --recipient recipient.txt report.pdf shared.age
lurker decrypt --method age --private-key identity.txt shared.age copy.pdf
lurker recipientList --method gnupg
lurker generateKeyFile transport.key
lurker encrypt --method openssl --key-file transport.key report.pdf report.cms
lurker decrypt --method openssl --key-file transport.key report.cms copy-cms.pdf
```

The original stays intact. Use fresh output paths. `--force` permits replacing a distinct regular output. Repeat `--recipient` for additional recipients. Only age requires hybrid recipients for new public-key encryption. GnuPG accepts OpenPGP fingerprints, public key files and `--passphrase-file`. OpenSSL CMS accepts compatible X.509 certificates and shared AES keys. GnuPG and OpenSSL are optional installed dependencies.

### Desktop App

Choose **Vault**, **Directory** or **File**, then an action and method. The sidebar follows the [CLI groups](actions.md). The File tab accepts one dropped regular file or a file picked in the form. Choose an output path and credential. Credentials are cleared after submission. Use the zoom controls for text sizing.

In **Shredder**, drop or choose one regular file. **Scramble** overwrites its contents with random bytes and keeps the file. **Shred** also deletes it after verification, bypassing Trash. Once you click either action, **it starts automatically in 10 seconds**. Click the action in the dialog to start immediately, or cancel with **Cancel**, Escape or by closing the window. Earlier copies may survive on SSDs, in snapshots or in backups.

For **Vault → Create** and **Migrate encryption**, open **Advanced options → Filesystem**. The menu marks the default for the destination and shows which filesystems the platform and encryption method support. Greyed-out entries explain what is missing. After installing a prerequisite, close and reopen Advanced options to refresh the list. The backend checks the actual target and size before formatting.

Use the sun or moon beside **Lurker** to switch between light and dark. Open the adjacent menu and choose **System** to follow the desktop theme. Lurker starts in dark mode and remembers your choice across launches. Switching themes leaves the current form intact.

### Linux VeraCrypt access

```sh
lurker create --method veracrypt vault.hc --size 1GiB
mkdir private
lurker mount --method veracrypt vault.hc private
lurker unmount private
```

VeraCrypt has no public identifying header. Specify `--method veracrypt` for an unidentified volume. Lurker authenticates it locally. It accepts a password or one keyfile with the default PIM. Linux uses the login-user path for eligible regular files when the bundled crypto helper, [separately installed filesystem helper](../DIRECTIVES/ENVIRONMENT_SETUP/native/linux-userspace/HOST_FILESYSTEM.md) and FUSE runtime are ready. Device operations and other kernel paths request authorization as needed. Failed authentication never triggers an elevated retry. Close uses the owning session.

The native VeraCrypt console owns the entropy and confirmation prompts for `changeKey`, `metadataBackup` and `metadataRestore`. Run those actions in a terminal with `--method veracrypt` and follow the file prompt exactly. Linux `testKey` uses cryptsetup. The backup check authenticates a temporary header copy on Linux without proving a match to the original. Other platforms can check backup length only. Availability depends on the console or tcplay backend included for your platform.

## Directory and native BSD CLI backends

```bash
lurker create --method gocryptfs ./encrypted-profile
lurker mount ./encrypted-profile ./profile-mount
lurker unmount ./profile-mount
```

Directory create takes no size, `--cipher` or replacement flag. Select `cryfs`,
`cryptomator` or FreeBSD `pefs` in the same form where the approved matrix allows
it. Packaged gocryptfs, CryFS and Cryptomator on macOS require separately
installed FUSE-T with its File System Extensions entry enabled in System
Settings. For gocryptfs, install the versioned helper listed in the
[macOS requirements](../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
for your Lurker release.

FreeBSD uses the bundled CryFS engine with the host's FUSE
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
(OpenBSD), and LUKS1/UFS (DragonFly). Native containers take `FILE --size SIZE` and
administrator authorization. NetBSD CGD also accepts GPT data partitions.
Keep NetBSD `.cgdparams` and PEFS `.pefs.conf`/`.pefs.db` metadata with their
encrypted data. OpenBSD CRYPTO and RAID1C refuse read-only attachment.


On NetBSD, identify the intended GPT wedge before using destructive creation:

```sh
sudo lurker create --method cgd --filesystem ufs2 /dev/dkN --force
sudo lurker mount --method cgd /dev/dkN /mnt/vault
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

The DragonFly BSD package includes `lurker-tcplay` for VeraCrypt.
Use the native administrator authorization path for these operations.

```bash
lurker create --method veracrypt --cipher aes ./vault.hc --size 1GiB
mkdir ./vault-mount
lurker mount --method veracrypt ./vault.hc ./vault-mount
lurker sessionList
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
come from each mount and apply to the invoking user. Use portable ASCII
filenames. The tested DragonFly FAT32 driver rejects directory `fsync`
and lacks the locking SQLite needs. On both FAT32 and HAMMER2, abrupt
power loss can lose writes after `fsync` reports success. The tested
native mapper cannot enforce a read-only mapping.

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
lurker create --method raid1c --member ./mirror-b.img ./mirror-a.img --size 1GiB
mkdir ./mirror-mount
lurker mount --method raid1c --member ./mirror-b.img ./mirror-a.img ./mirror-mount
lurker unmount ./mirror-mount
```

Keep both members and the `.raid1c.json` descriptor. To unlock an existing
array with only one surviving member, use
`lurker mount --method raid1c --degraded ./mirror-a.img ./mirror-mount`.
RAID1C uses a password and refuses forced replacement of existing files.

## macOS Drag-and-Drop Installer

Open `dist/Lurker-0.1.0-macos-arm64.dmg` on Apple Silicon (or the `x86_64` DMG when built on Intel), then drag **Lurker.app** onto **Applications** and eject the image. The app bundles its CLI, helper, selected private backends, fonts, icons and UI resources. No `.pkg`, terminal installation, or separately installed Lurker CLI is needed.

The installer opens an 800-point-wide Finder window with an illustrated Retina background, fixed app/Applications icon positions, and hidden supporting files. Its saved Finder settings are authored directly, so building does not require Finder automation or changing system preferences.

The script builds the architecture of the current Rust toolchain, derives the minimum macOS version from the binaries, verifies the bundle signature and disk-image checksum, and writes a `.sha256` checksum next to the DMG. Apple encryption uses built-in system tools. The private VeraCrypt backend is bundled; its matching FUSE runtime remains a separately installed prerequisite. Optional directory backends include their private runtimes; a system Java or Go installation is not required. See the [macOS packaging guide](../DIRECTIVES/BUILD_AND_PACKAGING/packaging/macos-backends.md).

Local builds are ad-hoc signed and are not Apple-notarized. Distribution signing can use `CODESIGN_IDENTITY`, but notarization is a separate release step requiring a Developer ID distribution certificate and Apple credentials. See https://developer.apple.com/developer-id/.

## macOS Containers

The macOS backend implementations are:

- **Apple Encryption** (default): an AES-256 encrypted, read/write `.dmg` virtual disk with APFS inside. Encryption protects the disk image, not individual files or the host filesystem. This uses Apple DiskImages encryption, not system FileVault.
- **APFS (Encrypted)** (`--method apfs`): a plain disk image containing a natively encrypted APFS volume, or an unmounted external data partition initialized with `--force`. Password only. APFS unlock/lock uses `diskutil`; physical disks remain unqualified.
- **VeraCrypt**: a normal file container with AES, Serpent, or Twofish, SHA-512, and an exFAT filesystem inside.

Apple encryption uses the built-in `/usr/bin/hdiutil`. VeraCrypt unmount uses `/usr/sbin/diskutil` to reject busy filesystems. The packaged private VeraCrypt backend uses separately installed macFUSE with its kernel extension approved. Directory vaults use local FUSE-T/FSKit. For a source build, stage the private backend with `tools/build/packaging/build-macos-backends.py`.

Build and install the same binaries as above. Keep `lurker-helper` next to `lurker-desktop`. On macOS the helper runs in the login user session; Linux pkexec/sudo escalation is not used.

```bash
lurker create ./vault.dmg --size 4GiB
lurker create --method apple ./apple-vault.dmg --size 4GiB
lurker create --method veracrypt --cipher serpent ./vault.hc --size 4GiB
mkdir -p "$HOME/vault-mount"
lurker mount ./vault.dmg "$HOME/vault-mount"
lurker unmount "$HOME/vault-mount"
```

For Apple disk images, select a new regular file of at least 32 MiB. The encryption profile is AES-256. Use an empty mountpoint. Passphrases are passed through stdin, never command arguments; spaces are preserved and embedded NUL/newline characters are rejected.

The Vault tab supports Apple images, APFS and VeraCrypt. The session list includes the current user's encrypted Apple disk images and VeraCrypt volumes, including containers mounted outside Lurker. Unmount accepts the container file, mountpoint, or its virtual device and detaches that one container. Tags remain Linux LUKS-only.

Existing Linux LUKS containers require Linux. Existing Linux VeraCrypt containers created by Lurker contain Btrfs, which macOS cannot mount natively. New macOS VeraCrypt containers use exFAT; Linux can read them with VeraCrypt. Apple disk images require macOS.

Native tool limitations are returned as errors and never justify replacing a previous container. During native testing, macOS rejected creating an encrypted APFS image directly on a mounted exFAT disk-image host; mounting an existing encrypted image from that host succeeded. Create on a supported host filesystem and copy the closed container if this native error occurs.

Apple disk-image background: https://support.apple.com/guide/disk-utility/create-a-disk-image-dskutl11888/mac

VeraCrypt command reference: https://veracrypt.io/en/Command%20Line%20Usage%20for%20Unix.html

## Credentials and LUKS keyslots

`generatePassphrase` prints a 43-character URL-safe password. `generateKeyFile FILE` writes 32 random bytes to a new private file. Both use the OS random source and take no method. Use `--key-file FILE` for LUKS, VeraCrypt, FreeBSD GELI and PEFS where supported.

```sh
lurker generateKeyFile vault.key
lurker generateKeyFile backup.key
lurker create --method luks2 --key-file vault.key vault.img --size 4GiB
lurker metadataDump vault.img --json
lurker addKey vault.img --new-key-slot 1 --key-file vault.key --new-key-file backup.key
lurker testKey vault.img --key-slot 1 --key-file backup.key
lurker metadataBackup vault.img --output vault.header
lurker check vault.img --backup vault.header
lurker removeKey vault.img --key-slot 1 --key-file vault.key
```

LUKS1 has eight slots. LUKS2 has up to 32, subject to header space. `changeKey` verifies a replacement in a spare slot before retiring the original. `removeKey` requires a surviving credential and refuses to remove the last usable slot. Protect backups separately. Old headers can restore access through retired credentials. A matching UUID alone cannot prove successful recovery.

### Native APFS vaults on macOS

```bash
lurker create --method apfs ./native-apfs.dmg --size 1GiB
lurker mount --method apfs ./native-apfs.dmg ~/vault-mount
lurker unmount ~/vault-mount
```

Auto detection supports these vaults. For APFS maintenance actions select the volume device with `--method apfs`. The outer image attaches without credentials while the inner APFS volume remains locked. Creation on a selected external data partition requires `--force` and erases that partition. Whole disks and internal disks are refused. Physical-hardware qualification remains pending.

## CLI action reference

**39 public actions.** Both frontends use the same action catalog. See the [CLI examples](#cli) and run `lurker help` to inspect your build.

[Actions by group](actions.md#main-actions) · [Main actions](#1-main-actions) · [Main methods](#2-main-actions-by-encryption-method) · [Removed actions](#3-removed-actions)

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
| `recipientSet` | — | — | ✓ | High | Replace recipients or add a GnuPG recipient |
| `signatureCreate` | — | — | ✓ | High | Create a detached signature |
| `signatureVerify` | — | — | ✓ | High | Verify the expected signer |
| `methodList` | ✓ | ✓ | ✓ | High | Show methods and capabilities |
| `methodBenchmark` | ✓ | ✓ | ✓ | High | Compare encryption performance |
| `check` | ✓ | ✓ | ✓ | High | Validate integrity, backups or keys |
| `scramble` | — | — | ✓ | High | Overwrite a file with random bytes and keep its original length |
| `shred` | — | — | ✓ | High | Overwrite a file, verify it and delete it |

- `lurker scramble FILE` and `lurker shred FILE` require typing the action name at a terminal. Both overwrite one regular file without an encryption method. Earlier copies may survive on SSDs, in snapshots or in backups.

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
| `testKey` | LUKS, VC (Linux or tcplay), APFS, GELI | PEFS | — |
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

[`recipientSet`](usage.html#file-recipientSet) writes a new copy for the specified recipients with a fresh content key. For a GnuPG message with only public-key recipients, `recipientSet --add` keeps the existing recipients, content key and encrypted payload. Earlier copies remain readable with their original credentials.

`check` covers backup validation, supported image checksums, gocryptfs integrity scans and file or key checks as applicable. Metadata backups exclude payloads. `sessionClose` targets Linux and BSD. `methodBenchmark` measures Lurker workflows across methods.

### 3. Removed actions

#### Consolidated into other actions (8)

| Action | Methods | Replacement |
| --- | --- | --- |
| `addRecipient` | GnuPG | `recipientSet --add` |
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
