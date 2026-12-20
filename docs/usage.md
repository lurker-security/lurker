# Usage

[Install](#installation-requirements) · [CLI examples](#cli) · [Desktop](#desktop-app) · [Supported methods](../README.md) · [Action reference](#cli-action-reference) · [Native commands](usage.html#disk)

## Installation requirements

Choose the binary for your OS release and architecture from
https://github.com/lurker-security/lurker/releases.
Use your package manager to update system tools. Bundled engines update with Lurker.

| What you want to use | What you need |
| --- | --- |
| age or a portable directory engine | Lurker includes the engines [supported on your platform](../DIRECTIVES/SPECS/CATALOGS/README.md). |
| VeraCrypt | DragonFly BSD supplies `tcplay`. Lurker includes VeraCrypt on Linux, macOS, FreeBSD and OpenBSD. |
| LUKS, Apple disk images, APFS Encrypted or native BSD encryption | Use the OS tools. Linux needs `cryptsetup` for LUKS. FreeBSD uses `pefs-kmod` for PEFS. |
| GnuPG or OpenSSL CMS | Install the corresponding supported tool if it is missing. CMS needs OpenSSL 3 or newer and its matching libcrypto. |
| An additional filesystem | Prefer your OS's official stable formatter and driver packages. Check the [filesystem requirements](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md) for any separate helper or extension. |

To mount an unlocked volume, you also need a driver for the filesystem
inside it. You may need to enable user mounts, load a module, update
`mkinitcpio` hooks or approve macFUSE with Reduced Security on macOS.
See [experimental filesystem limits](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).

### If a vault won't open

Check `reason` and `requires` in `lurker methodList --json`. Never use
`create` to reopen existing data. Restore missing metadata from the
original backup. PEFS needs `.pefs.conf` and `.pefs.db` together.
NetBSD CGD needs the original `.cgdparams`.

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

### LUKS and VeraCrypt file modes

Use `--mode privileged` or `--mode unprivileged` for a regular file with
`create`, `open`, `mount` or the vault forms of `encrypt` and `decrypt`.
The choice applies to one operation. After closing the vault you can open
the same file in another supported mode without conversion.

On Linux, for example, create a LUKS2 file as your login user and then
mount it through the native kernel driver.

```sh
lurker create --method luks2 --mode unprivileged --size 1GiB vault.luks
mkdir private
lurker mount --mode=privileged vault.luks private
lurker sessionStatus private
lurker unmount private
```

- Linux defaults to privileged LUKS1 and LUKS2. VeraCrypt prefers the
  login-user route when available. Only native Linux LUKS accepts `--tag`.
- For unprivileged Linux access, run without `sudo`. Enable FUSE and install
  the [LUKS worker](../lurker/native/linux/luks/README.md) or the private
  VeraCrypt engine. Creation and mounting also need `lurker-fs`. Opening
  without mounting works independently of that filesystem helper.
- macOS runs VeraCrypt file encryption as the login user. ZFS filesystem
  operations may ask for separate administrator approval.
- FreeBSD and OpenBSD support privileged VeraCrypt. DragonFly BSD supports
  privileged LUKS1 and VeraCrypt.

When the OS supports only one mode for a file vault, either `--mode` value
uses that mode. The CLI tells you which one. For example, on OpenBSD,
`--mode unprivileged` still uses privileged VeraCrypt and may require
administrator approval.

On Linux, a missing prerequisite stops an explicitly selected mode.
Lurker never retries a failed unlock with more privilege. Omit `--mode`
on `close`, `unmount` and `sessionClose` to use the session owner. Where
both modes exist, a supplied mode must match the owner.
Devices, directories, individual-file encryption and maintenance have
their own authorization rules and reject `--mode`.

Use `lurker methodList --json` to see availability and reasons under
`vault_modes` for each action. Session JSON reports `effective_mode`,
`backend` and `filesystem_authority`.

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

The **Privileged** and **Unprivileged** buttons appear beside the method
only when the OS supports both modes for that file vault. Choose either
compatible mode. Lurker checks permissions and required tools when you
submit the action. The session list shows the owning mode.

In **Shredder**, drop or choose one regular file. **Scramble** overwrites its contents with random bytes and keeps the file. **Shred** also deletes it after verification, bypassing Trash. Once you click either action, **it starts automatically in 10 seconds**. Click the action in the dialog to start immediately, or cancel with **Cancel**, Escape or by closing the window. Earlier copies may survive on SSDs, in snapshots or in backups.

For **Vault → Create** and **Migrate encryption**, open **Advanced options → Filesystem**. The menu marks the default for the destination and shows which filesystems the platform and encryption method support. Greyed-out entries explain what is missing. After installing a prerequisite, close and reopen Advanced options to refresh the list. The backend checks the actual target and size before formatting.

Use the sun or moon beside **Lurker** to switch between light and dark. Open the adjacent menu and choose **System** to follow the desktop theme. Lurker starts in dark mode and remembers your choice across launches. Switching themes leaves the current form intact.

### Linux VeraCrypt access

```sh
lurker create --method veracrypt vault.hc --size 1GiB
mkdir private
lurker mount --method veracrypt --mode unprivileged vault.hc private
lurker unmount private
```

Specify `--method veracrypt` if Lurker cannot identify the volume.
Use a password or a single keyfile with the default PIM.

For [unprivileged file access](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#linux),
use the VeraCrypt engine and `lurker-fs` helper from the same Lurker
release. Enable FUSE for your login account.
Device operations request authorization as needed. A wrong password
never triggers an elevated retry.

The native VeraCrypt console owns the entropy and confirmation prompts for `changeKey`, `metadataBackup` and `metadataRestore`. Run those actions in a terminal with `--method veracrypt` and follow the file prompt exactly. Linux `testKey` uses cryptsetup. The backup check authenticates a temporary header copy on Linux without proving a match to the original. Other platforms can check backup length only. Available actions depend on the VeraCrypt console or DragonFly BSD's native `tcplay`.

## Directory and native BSD CLI backends

```bash
lurker create --method gocryptfs ./encrypted-profile
lurker mount ./encrypted-profile ./profile-mount
lurker unmount ./profile-mount
```

Choose `gocryptfs`, `cryfs`, `cryptomator` or FreeBSD `pefs` where
[supported](../DIRECTIVES/SPECS/CATALOGS/README.md#folder-encryption).
Omit the size, cipher and replacement options.

| Platform | Directory requirements |
| --- | --- |
| macOS | Install FUSE-T with FSKit support and enable File System Extensions in System Settings. |
| FreeBSD | Run CryFS and Cryptomator as the login user. Cryptomator includes Java and needs native FUSE3 and `fusefs`. Keep the desktop and helper together. |
| OpenBSD | Authorize CryFS through the CLI or desktop helper. Use base FUSE and private parent directories owned by your account for the vault and mountpoint. |

### Native BSD volumes

Native containers require administrator authorization and `FILE --size SIZE`.
The defaults are GELI/UFS2 on FreeBSD, CGD/FFSv2 on NetBSD, softraid
CRYPTO/FFS on OpenBSD and LUKS1/UFS on DragonFly BSD. OpenBSD CRYPTO
and RAID1C require writable attachments.

On NetBSD, identify the intended GPT wedge before using destructive creation:

```sh
sudo lurker create --method cgd --filesystem ufs2 /dev/dkN --force
sudo lurker mount --method cgd /dev/dkN /mnt/vault
sudo lurker unmount /mnt/vault
```

Physical CGD recovery parameters live in
`/var/db/lurker/cgd/<GPT-partition-UUID>.cgdparams`. Back up that mandatory file
with the encrypted partition. Wedge numbers can change after reboot; Lurker
finds the parameters from the current wedge's checked GPT UUID. Existing
parameters are never overwritten during create, even with `--force`; preserve
them before deliberately reusing a partition UUID.

For a new FreeBSD GELI image, plan for the full requested size on the backing
filesystem. Lurker reserves and syncs that space before formatting when the
filesystem supports native preallocation. On filesystems that decline
preallocation, new images use sparse files.

On FreeBSD, Btrfs and XFS need native formatters and the
[guardian](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#freebsd) from the
matching Lurker release. New GELI volumes use
512-byte encrypted sectors for these filesystems and 4096 bytes otherwise.
Existing volumes keep their geometry.

DragonFly BSD uses the stock `dm_target_linear` module for
[LUKS1](../DIRECTIVES/SPECS/CATALOGS/VAULTS.md#native-bsd-create-profiles).
Keep the entire original container. Each session uses a private metadata copy.

### DragonFly BSD VeraCrypt file containers

Lurker uses DragonFly BSD's built-in `tcplay` with administrator authorization.
On systems where `tcplay` uses `/dev/crypto`, it can enable software
cryptography system-wide for that device (`kern.cryptodevallowsoft=1`).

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

### OpenBSD RAID1C

Specify the size of each member of the two-file mirror.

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

Open the DMG for your Mac, drag **Lurker.app** to **Applications** and
eject the image. The app includes the desktop, helper and CLI. Run the
CLI at `/Applications/Lurker.app/Contents/MacOS/lurker`.

The same app works with either FUSE provider or both. Apple disk images
and APFS use built-in tools. Install macFUSE for VeraCrypt and enable its
kernel extension. For gocryptfs, CryFS and Cryptomator mounts, install
FUSE-T and enable its FSKit extension on macOS 26 or later. Run
`lurker methodList` to check for missing prerequisites.

## macOS Containers

| Method | What it encrypts | Requirements |
| --- | --- | --- |
| Apple disk image (default) | An AES-256 encrypted disk image with APFS inside by default | Built-in `hdiutil` |
| APFS Encrypted | The APFS volume inside a plain image or on an external data partition | Built-in `diskutil` and a password |
| VeraCrypt | A volume with exFAT inside by default | Bundled engine and separately installed macFUSE with its kernel extension approved |

```bash
lurker create ./vault.dmg --size 4GiB
lurker create --method apple ./apple-vault.dmg --size 4GiB
lurker create --method veracrypt --cipher serpent ./vault.hc --size 4GiB
mkdir -p "$HOME/vault-mount"
lurker mount ./vault.dmg "$HOME/vault-mount"
lurker unmount "$HOME/vault-mount"
```

For Apple disk images, use a new file of at least 32 MiB and an empty
mountpoint. Enter the passphrase at the prompt. Spaces are preserved.
NUL and newline characters are rejected.

The Vault tab supports Apple images, APFS and VeraCrypt. The session list includes the current user's encrypted Apple disk images and VeraCrypt volumes, including containers mounted outside Lurker. Unmount accepts the container file, mountpoint, or its virtual device and detaches that one container. Tags remain Linux LUKS-only.

For exchange with Linux, use VeraCrypt with exFAT. Opening Btrfs or XFS
on macOS requires the [guardian](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#macos)
and a regular VeraCrypt file. Both installers can write
`/usr/local/lib/libfuse3.4.dylib`. If FUSE-T replaced the native library,
reinstall macFUSE after FUSE-T to restore Btrfs and XFS support.
Lurker on macOS cannot open LUKS containers.

If macOS refuses to create an encrypted APFS image on a mounted exFAT
disk image, create it on a supported filesystem and copy it after closing.

### Native APFS vaults on macOS

```bash
lurker create --method apfs ./native-apfs.dmg --size 1GiB
mkdir -p ~/vault-mount
lurker mount --method apfs ./native-apfs.dmg ~/vault-mount
lurker unmount ~/vault-mount
```

Lurker detects APFS vaults automatically. The plain image can attach while
the inner volume stays locked. For maintenance, select the volume device
with `--method apfs`.

**Creating an APFS vault on an external partition erases that partition.**
Select an unmounted data partition and use `--force`. Lurker refuses
whole disks, internal disks and existing APFS containers. See the
[device limits](../DIRECTIVES/SPECS/CATALOGS/VAULTS.md#native-apfs-encrypted-data-volumes-macos).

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

[Environment setup](../DIRECTIVES/ENVIRONMENT_SETUP/README.md) · [Build and packaging](../DIRECTIVES/BUILD_AND_PACKAGING/README.md) · [Test suites](../DIRECTIVES/TEST_SUITES/README.md)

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

## License

This project is licensed under the GNU General Public License v3.0 only. See [LICENSE](../LICENSE).
