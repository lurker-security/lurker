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
| LUKS, Apple Encryption or native BSD encryption | Use the OS tools. Linux needs `cryptsetup` for LUKS. FreeBSD uses `pefs-kmod` for PEFS. |
| GnuPG or OpenSSL CMS | Install the corresponding supported tool if it is missing. CMS needs OpenSSL 3 or newer and its matching libcrypto. |
| An additional filesystem | Prefer your OS's official stable formatter and driver packages. Check the [filesystem requirements](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md) for any separate helper or extension. |

To mount an unlocked volume, you also need a driver for the filesystem
inside it. You may need to enable user mounts, load a module, update
`mkinitcpio` hooks or approve macFUSE with Reduced Security on macOS.
See [experimental filesystem limits](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).

### If a vault won't open

Check the reported missing dependencies. Never use
`create` to reopen existing data. Restore missing metadata from the
original backup. PEFS needs `.pefs.conf` and `.pefs.db` together.
NetBSD CGD needs the original `.cgdparams`.

## Current Products

### CLI

Use `lurker help` for supported actions and methods and `lurker ACTION --help` for the syntax of one action. Commands report missing dependencies when invoked. A listed method may require additional tools, filesystem support or authorization for a specific task.

```sh
lurker create vault.img --size 4GiB
mkdir vault
lurker open vault.img vault
lurker session status vault
lurker close vault
lurker session
```

| Command | Vault | Encrypted directory |
| --- | --- | --- |
| `open SOURCE MOUNTPOINT` | Unlock and mount | Mount |
| `open --no-mount SOURCE` | Unlock only | Unavailable |
| `close TARGET` | Unmount if needed and lock | Unmount and end the session |

`mount` is an exact alias of `open`. `unmount` is an exact alias of `close`.
**Both close commands lock vaults.** Use the source or current mountpoint.
After an external unmount, use the source if the vault remains unlocked.
To mount an unlocked vault, run `open SOURCE MOUNTPOINT`. Some drivers
require closing the vault first. If locking fails after unmount, release
any open handles and retry `close SOURCE`.

Close refuses busy storage by default. `close --force` requests a forced close on supported backends and can lose unsaved writes.

The OS handles shutdown and reboot. Close vaults and encrypted directories
before you shut down.

On Linux and BSD, use `lurker close --method METHOD --timeout SECONDS /absolute/source`
for a timed close. Run it with the required permissions. The command waits
for up to 119 seconds. If it returns 124, the close can still be in progress.
Check the worker and the mount before you try again.

Use `lurker session [list] [--json]` or `lurker session status TARGET [--json]`.
Select one source, mapping or mountpoint. Desktop Sessions shows the same
tracked vaults and directories. Use OS `mount` and `umount` for filesystem-only
changes where supported.

Deleting a named entry under `~/.lurker/session/` forgets it. Deleting that
directory forgets all entries. Direct storage operations still work, and
remounting an open vault leaves it forgotten until close and reopen.
Keep `~/.lurker/run/` intact while storage is active. Use a local home
directory. Exclude this runtime directory from backup and synchronization.
An internal mount can expose decrypted data there. A shared home can mix
runtime records from different hosts.

Privileged operations use a separate root-owned runtime directory.
Linux uses `/run/lurker-run/0/`, BSD uses `/var/run/lurker-run/0/` and
macOS uses `/private/var/run/lurker-run/0/`. Keep it intact until close
and recovery finish.

Choose `--method` to select a format. Files require a binary size such as `512MiB`. Device creation uses the entire selected device or partition, requires `--force` and destroys existing data. Directory creation takes no size. Use `--cipher aes|serpent|twofish` for LUKS or VeraCrypt and `--filesystem NAME` on platforms that offer a choice. Mount access follows the filesystem and driver. Choose an empty mountpoint.

Use `create` to initialize a vault or encrypted directory and `open` to access its contents. To move data between methods, mount both locations, copy the files and verify the copy before deleting any originals.

### LUKS and VeraCrypt file modes

Use `--mode privileged` or `--mode unprivileged` for a regular file with
`create` or `open`.
The choice applies to one operation. After closing the vault you can open
the same file in another supported mode without conversion.

On Linux, for example, create a LUKS2 file as your login user and then
mount it through the native kernel driver.

```sh
lurker create --method luks2 --mode unprivileged --size 1GiB vault.luks
mkdir private
lurker open --mode=privileged vault.luks private
lurker session status private
lurker close private
```

- Linux defaults to privileged LUKS1 and LUKS2 using the system's
  `cryptsetup` and dm-crypt. Both modes use system `cryptsetup` to create
  LUKS headers. Only unprivileged file access uses the bundled LUKS worker.
  VeraCrypt prefers the login-user route when available. Only native Linux
  LUKS accepts `--tag`.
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
on `close` to use the session owner. Where
both modes exist, a supplied mode must match the owner.
Devices, directories, individual-file encryption and maintenance have
their own authorization rules and reject `--mode`.

Session JSON reports `effective_mode`,
`backend` and `filesystem_authority`.

### Encrypt and decrypt individual files

```sh
lurker encrypt --method age --passphrase report.pdf report.age
lurker decrypt --method age --passphrase report.age restored.pdf
lurker generateKeyPair --method age --output identity.txt
lurker recipientExport --method age --private-key identity.txt --output recipient.txt
lurker encrypt --method age --recipient recipient.txt report.pdf shared.age
lurker decrypt --method age --private-key identity.txt shared.age copy.pdf
lurker generateKeyFile transport.key
lurker encrypt --method openssl --key-file transport.key report.pdf report.cms
lurker decrypt --method openssl --key-file transport.key report.cms copy-cms.pdf
```

The original stays intact. Use fresh output paths. `--force` permits replacing a distinct regular output. Repeat `--recipient` for additional recipients. Only age requires hybrid recipients for new public-key encryption. GnuPG accepts OpenPGP fingerprints, public key files and `--passphrase-file`. OpenSSL CMS accepts compatible X.509 certificates and shared AES keys. GnuPG and OpenSSL are optional installed dependencies.

### Desktop App

Lurker opens on **Sessions**. **Vault** and **Directory** share the same
rows. Select **Device**, **Vault File** or **Directory** under **Kind**.
Type or browse for the source and mount point, then select **Open**.
Use **Add Row** for another target. The **×** at the end of an empty row removes it, even
when it is the last row. Closing a session removes its row.

Choose the circled **i** to open the details sidebar. It shows the session
owner mode, public metadata and available key slots. Metadata and key
buttons depend on the method and platform. Some operations require closed
storage. You can also open a form from a draft row. Use the zoom controls
to adjust the view from 80% to 250%. Click the percentage to reset it.

- **Close All** waits five seconds and requests a normal close for each
  tracked session. Escape or **Cancel** stops the countdown. Busy sessions can stay open.
- **FORCE Close All** starts a five-second countdown without a confirmation
  dialog. Press Escape or click **Cancel** to stop it. Click the force
  button again to start immediately. **A double-click skips the wait.**
  A forced close can lose unsaved changes. Support depends on the backend.

**Vault** and **Directory** both use **Open** and **Close**. Vault Open has
**Mount** selected by default. Clear it for the equivalent of `open --no-mount`.
Directory Open always requires a mountpoint. An unlocked, unmounted vault
shows a split **Open** button with **Close** in its dropdown. After an external
unmount, refresh Sessions, choose a mountpoint and select **Open** to reuse
the unlocked vault. If the mountpoint is empty, Open prompts for one.
Session buttons retain the same width with or without a dropdown. Create is
available only in the sidebar.

Use the method buttons and choose a target in the sidebar forms. **Privileged** and
**Unprivileged** appear when the OS supports both modes for the file
vault. **Vault → Create** shows the filesystem choices and default for
the target. Enter a size in MiB, GiB or TiB. Fractional values must
resolve to whole MiB.

Use the arrow beside a target or credential type to change it. Click the
type name to open the picker or focus the input. Clearing the input keeps
the type selected. Switching types preserves each value in the form.
Lurker uses only the selected value when you submit.

**Generate** can fill a new passphrase or save a new key file.
Save the credential before submitting.
There is no repeat-passphrase field. Submission clears the credentials.
For **Keys → VeraCrypt → Replace Key**, follow the native prompts in the dialog
and send the current or new passphrase when requested.

**File** accepts one dropped regular file or a file picked in the form.
Choose an output path and a credential. In **Combined** encryption, GnuPG
lets you use recipients with either a **Keyfile** (first line only) or a
typed **Passphrase**. OpenSSL CMS lets you combine recipient certificates,
a **Passphrase** and a **Keyfile** (32 raw bytes or 64 hexadecimal digits).

Under **Recipients**, choose **Export**
to share public material or **Set** to change recipients on an encrypted file.
Use **Utilities → Digital Signature** to **Sign** a file or **Verify** a
detached signature with GnuPG or OpenSSL CMS. Utilities also holds **Generate**,
**Benchmark** and **Check**. The passphrase generator displays the result
in the form and offers **Copy**.

In **Utilities**, **Scramble** overwrites one regular file with random
bytes and keeps the file. **Shredder** also deletes it after verification,
bypassing Trash. Once you click either action, **it starts automatically
in 10 seconds**. Click the action in the dialog to start immediately, or
cancel with **Cancel**, Escape or by closing the window. Earlier copies
may survive on SSDs, in snapshots or in backups.

Use the sun or moon beside **Lurker** to switch between light and dark. Open the adjacent menu and choose **System** to follow the desktop theme. Lurker starts in dark mode and remembers your choice across launches. Switching themes leaves the current form intact.

### Linux VeraCrypt access

```sh
lurker create --method veracrypt vault.hc --size 1GiB
mkdir private
lurker open --method veracrypt --mode unprivileged vault.hc private
lurker close private
```

Specify `--method veracrypt` if Lurker cannot identify the volume.
Use a password or a single keyfile with the default PIM.

For [unprivileged file access](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#linux),
use the VeraCrypt engine and `lurker-fs` helper from the same Lurker
release. Enable FUSE for your login account.
Device operations request authorization as needed. A wrong password
never triggers an elevated retry.

The native VeraCrypt console owns the entropy and confirmation prompts for `changeKey`, `metadataBackup` and `metadataRestore`. In the CLI, run those actions in a terminal with `--method veracrypt` and follow the file prompt exactly. The desktop provides a private console for **Replace Key**. Linux `testKey` uses cryptsetup. The backup check authenticates a temporary header copy on Linux without proving a match to the original. Other platforms can check backup length only. Available actions depend on the VeraCrypt console or DragonFly BSD's native `tcplay`.

## Directory and native BSD CLI backends

```bash
lurker create --method gocryptfs ./encrypted-profile
lurker open ./encrypted-profile ./profile-mount
lurker close ./profile-mount
```

Choose `gocryptfs`, `cryfs`, `cryptomator` or FreeBSD `pefs` where
[supported](../DIRECTIVES/SPECS/CATALOGS/README.md#folder-encryption).
Omit the size, cipher and replacement options.

On FreeBSD and NetBSD, save and close a file in every application before
moving it between directories inside a CryFS mount. A move can succeed
while an open handle still points to the old directory. If the new name
appears missing, close the open handles and verify the destination before
retrying the move or removing the old directory.

| Platform | Directory requirements |
| --- | --- |
| macOS | Install FUSE-T with FSKit support and enable File System Extensions in System Settings. |
| FreeBSD | Run CryFS and Cryptomator as the login user. Cryptomator includes Java and needs native FUSE3 and `fusefs`. Keep the desktop and helper together. |
| OpenBSD | Authorize CryFS through the CLI or desktop helper. Use base FUSE and private parent directories owned by your account for the vault and mountpoint. |
| NetBSD | Run CryFS as your login user. See [NetBSD CryFS access](#netbsd-cryfs-access). |

### FreeBSD CryFS

If CryFS stops unexpectedly, a new directory can be missing when you reopen
the vault, even after a successful sync. Avoid CryFS on FreeBSD for workloads
that require synced writes to survive a crash. Keep a separate backup and
wait for `lurker close` or **Close** to succeed before shutting down. After
an unexpected exit, verify recent changes before writing again.

### NetBSD CryFS access

Create and Open both mount a filesystem. The CLI and desktop report missing
permissions together before changing the directory. Installation leaves the
system settings unchanged.

An administrator must approve both settings. User mounts apply system-wide.
Device access lets members of the selected group use PUFFS with other
programs too. Keep the device owner set to `root`. Restrict group membership
to trusted accounts.

On a fresh NetBSD system, an administrator can use the following example as
root. First verify that `/dev/puffs` points to the character device
`/dev/putter`. Replace `LOGIN` with the account name. The group name
`puffs` is an example. Preserve existing access rules on a configured system.

```sh
groupadd puffs &&
    chgrp puffs /dev/putter &&
    chmod 0660 /dev/putter &&
    usermod -G puffs LOGIN &&
    sysctl -w vfs.generic.usermount=1
```

To keep user mounts enabled after a restart, set `vfs.generic.usermount=1`
in `/etc/sysctl.conf`. After a group change, sign out and back in. Check
access as the login user.

```sh
sysctl -n vfs.generic.usermount
test -r /dev/puffs && test -w /dev/puffs && echo "PUFFS access ready"
```

The first command must print `1`. The second must print `PUFFS access ready`.

### Native BSD volumes

Native containers require administrator authorization and `FILE --size SIZE`.
The defaults are GELI/UFS2 on FreeBSD, CGD/FFSv2 on NetBSD, softraid
CRYPTO/FFS on OpenBSD and LUKS1/UFS on DragonFly BSD. OpenBSD CRYPTO requires writable attachments.

On NetBSD, identify the intended GPT wedge before using destructive creation:

```sh
sudo lurker create --method cgd --filesystem ufs2 /dev/dkN --force
sudo lurker open --method cgd /dev/dkN /mnt/vault
sudo lurker close /mnt/vault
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

### Renaming open files on OpenBSD

On some FUSE mounts, an application can rename an open file and read it
by its new name, then get “No such file or directory” (`ENOENT`) when it
checks the original file descriptor with `fstat`. This affects exFAT and
NTFS inside softraid CRYPTO and VeraCrypt file vaults, and files in a
CryFS mount with NTFS backing.

Close files before renaming them on these mounts. If your application
keeps files open across renames, choose FFSv1 or FFSv2 inside a new
OpenBSD file vault. Lurker cannot repair an application's open descriptor.
Opening the new name again could select a different file.

### DragonFly BSD VeraCrypt file containers

Lurker uses DragonFly BSD's built-in `tcplay` with administrator authorization.
On systems where `tcplay` uses `/dev/crypto`, it can enable software
cryptography system-wide for that device (`kern.cryptodevallowsoft=1`).

```bash
lurker create --method veracrypt --cipher aes ./vault.hc --size 1GiB
mkdir ./vault-mount
lurker open --method veracrypt ./vault.hc ./vault-mount
lurker session
lurker close ./vault-mount
```

New DragonFly VeraCrypt files use HAMMER2 with the `DATA` label. The filesystem
root stores the invoking user's ownership and private permissions. Mount
detects the filesystem after authenticating the container. To reclaim space
after deleting files from a full HAMMER2 vault, run `hammer2 bulkfree` twice as
an administrator with the mounted vault as the path.

For exchange with VeraCrypt on another OS, select `--filesystem fat32` or
choose **FAT32** in the desktop create form. Use a normal file container with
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
retry `lurker close` by source to let Lurker check and release
the journaled resources. After an interrupted create, close by the original
destination and inspect the staging path reported by Lurker. Keep the original
image and use the native filesystem recovery tools on a verified copy.

## macOS Drag-and-Drop Installer

Open the DMG for your Mac, drag **Lurker.app** to **Applications** and
eject the image. The app includes the desktop, helper and CLI. Run the
CLI at `/Applications/Lurker.app/Contents/MacOS/lurker`.

The same app works with either FUSE provider or both. Apple Encryption uses built-in tools. Install macFUSE for VeraCrypt and enable its
kernel extension. For gocryptfs, CryFS and Cryptomator mounts, install
FUSE-T and enable its FSKit extension on macOS 26 or later. The desktop shows missing prerequisites.

## macOS Containers

**Privacy on a shared Mac.** Mount exFAT, FAT32 and FUSE-T directories
inside a folder that only you can enter. Keep that folder private until
you close the mount. Other local users can read and change mounted files
if they can reach the mount through its parent. Mode `0700` on the mount
point alone does not prevent this access.

| Method | What it encrypts | Requirements |
| --- | --- | --- |
| Apple Encryption (default) | An AES-256 disk image for files or an encrypted APFS volume for devices | A password and the built-in `hdiutil` and `diskutil` tools |
| VeraCrypt | A volume with exFAT inside by default | Bundled engine and separately installed macFUSE with its kernel extension approved |

```bash
lurker create ./vault.dmg --size 4GiB
lurker create --method apple ./apple-vault.dmg --size 4GiB
lurker create --method veracrypt --cipher serpent ./vault.hc --size 4GiB
mkdir -m 700 "$HOME/vault-mount" &&
  mkdir "$HOME/vault-mount/plain" &&
  lurker open ./vault.dmg "$HOME/vault-mount/plain"
lurker close "$HOME/vault-mount/plain"
```

For Apple disk images, use a new file of at least 32 MiB and an empty
mountpoint. Enter the passphrase at the prompt. Spaces are preserved.
NUL and newline characters are rejected.

The Vault tab supports Apple Encryption and VeraCrypt. Sessions shows only tracked entries.

For exchange with Linux, use VeraCrypt with exFAT. Opening Btrfs or XFS
on macOS requires the [guardian](../DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#macos)
and a regular VeraCrypt file. Both installers can write
`/usr/local/lib/libfuse3.4.dylib`. If FUSE-T replaced the native library,
reinstall macFUSE after FUSE-T to restore Btrfs and XFS support.
Lurker on macOS cannot open LUKS containers.

If macOS refuses to create an encrypted image containing APFS on a mounted exFAT
disk image, create it on a supported filesystem and copy it after closing.

### Apple Encryption targets

Choose **Apple Encryption** in the desktop or use `--method apple` in the CLI.

- **Vault File** uses `hdiutil` to encrypt the entire disk image. Choose APFS
  (default), exFAT, FAT32, NTFS or ZFS inside the image. Some filesystems
  require additional tools.
- **Device** uses `diskutil` to create an encrypted APFS volume. The desktop
  shows **APFS (Encrypted)** as the only filesystem. Omit
  `--filesystem`, `--size` and `--cipher`. Use an unmounted, dedicated data
  disk or partition. Lurker rejects startup disks and disks with existing
  APFS containers.

**Creating a device vault erases the selected target.** A whole disk loses
all partitions. Check the device identifier and your backup before using
`--force` or confirming the desktop override.

On another Mac, choose the image file or the encrypted APFS data volume and
enter its password. macOS locks encrypted APFS devices on unmount. For
vault files, use `close` to detach the image.

## Credentials and LUKS keyslots

`generatePassphrase` prints a 43-character URL-safe password by default.
Use `--length N` for 1 to 4096 characters. Select any combination of
`--uppercase`, `--lowercase`, `--numbers`, `--special-characters` (ASCII
punctuation) and `--space`. With any of these flags, the password contains
only the selected sets and at least one character from each. Combine spaces
with another set. For example, `lurker generatePassphrase --length 24 --lowercase --numbers`
prints 24 lowercase letters and digits.

`generateKeyFile FILE` writes 32 random bytes to a new private file. Both generators use the OS random source and take no method. Use `--key-file FILE` for LUKS, VeraCrypt, FreeBSD GELI and PEFS where supported.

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

**25 public actions.** Both frontends use the same action catalog. See the [CLI examples](#cli) and run `lurker help` to inspect your build.

[Actions by group](actions.md#main-actions) · [Main actions](#1-main-actions) · [Main methods](#2-main-actions-by-encryption-method) · [Removed actions](#3-removed-actions)

✓ means at least one method applies. — means none. Value estimates user benefit. Coverage depends on the host and provider.

### 1. Main actions

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `create` | ✓ | ✓ | — | Critical | Initialize encrypted storage |
| `open` | ✓ | ✓ | — | Critical | Unlock and mount, with optional vault-only `--no-mount` |
| `close` | ✓ | ✓ | — | Critical | Unmount and lock a vault or end a directory session |
| `encrypt` | — | — | ✓ | Critical | Encrypt a file |
| `decrypt` | — | — | ✓ | Critical | Decrypt a file |
| `session` | ✓ | ✓ | — | High | List or inspect tracked sessions |
| `addKey` | ✓ | — | — | High | Enroll a new credential |
| `removeKey` | ✓ | — | — | High | Remove a slot, preserving access |
| `changeKey` | ✓ | ✓ | — | High | Replace or upgrade a credential |
| `testKey` | ✓ | ✓ | — | High | Authenticate without opening a session |
| `generatePassphrase` | ✓ | ✓ | ✓ | Medium | Generate a random password |
| `generateKeyFile` | ✓ | ✓ | ✓ | High | Write 32 random bytes to a new file |
| `generateKeyPair` | — | — | ✓ | High | Generate an asymmetric key pair |
| `metadataDump` | ✓ | ✓ | ✓ | High | Read metadata and keyslots |
| `metadataBackup` | ✓ | ✓ | — | Critical | Save recovery metadata only |
| `metadataRestore` | ✓ | ✓ | — | Critical | Restore metadata to closed storage |
| `metadataRepair` | ✓ | — | — | Critical | Fix LUKS header or reencryption metadata |
| `recipientExport` | — | — | ✓ | High | Export public recipient material |
| `recipientSet` | — | — | ✓ | High | Replace recipients or add a GnuPG recipient |
| `signatureCreate` | — | — | ✓ | High | Create a detached signature |
| `signatureVerify` | — | — | ✓ | High | Verify the expected signer |
| `benchmark` | ✓ | ✓ | ✓ | High | Compare encryption performance |
| `check` | ✓ | ✓ | ✓ | High | Validate integrity, backups or keys |
| `scramble` | — | — | ✓ | High | Overwrite a file with random bytes and keep its original length |
| `shred` | — | — | ✓ | High | Overwrite a file, verify it and delete it |

- `lurker scramble FILE` and `lurker shred FILE` require typing the action name at a terminal. Both overwrite one regular file without an encryption method. Earlier copies may survive on SSDs, in snapshots or in backups.

- For individual files, `encrypt` and `decrypt` take `INPUT OUTPUT` and write a separate file. Decryption can detect a supported file header.
- `close` refuses busy storage by default. `--force` requests a native forced close where supported. Unsaved writes can be lost.
- Save a binary copy of the original header before running `metadataRepair`. It can fix certain metadata errors but cannot reconstruct destroyed key material. Use `metadataRestore` to restore a known-good backup.
- `generateKeyFile` and `generatePassphrase` need no method. `generateKeyPair` requires `--method age|gnupg|openssl`. CMS recipients also need a matching X.509 certificate.

### 2. Main actions by encryption method

LUKS covers LUKS1 and LUKS2. VC = VeraCrypt · Apple = Apple Encryption · CRYPTO = OpenBSD softraid · CMS = OpenSSL CMS.

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `create` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `open` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `close` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `encrypt` | — | — | age, GnuPG, CMS |
| `decrypt` | — | — | age, GnuPG, CMS |
| `session` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `addKey` | LUKS, GELI | — | — |
| `removeKey` | LUKS, GELI | — | — |
| `changeKey` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, Cryptomator³ | — |
| `testKey` | LUKS, VC (Linux or tcplay), Apple (devices), GELI | PEFS | — |
| `generatePassphrase` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `generateKeyFile` | LUKS, VC, GELI | PEFS | CMS |
| `generateKeyPair` | — | — | age, GnuPG, CMS |
| `metadataDump` | LUKS, VC¹, Apple, GELI, CGD² | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `metadataBackup` | LUKS, VC, GELI, CGD | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRestore` | LUKS, VC, GELI, CGD | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRepair` | LUKS | — | — |
| `recipientExport` | — | — | age, GnuPG, CMS |
| `recipientSet` | — | — | age, GnuPG, CMS |
| `signatureCreate` | — | — | GnuPG, CMS |
| `signatureVerify` | — | — | GnuPG, CMS |
| `benchmark` | LUKS, VC, Apple, GELI, CGD, CRYPTO | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `check` | LUKS, VC, Apple (files), GELI, CGD | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |

¹ Active volume or tcplay. ² Original CGD parameters. ³ Requires Cryptomator library integration.

[`recipientSet`](usage.html#file-recipientSet) writes a new copy for the specified recipients with a fresh content key. For a GnuPG message with only public-key recipients, `recipientSet --add` keeps the existing recipients, content key and encrypted payload. Earlier copies remain readable with their original credentials.

`check` covers backup validation, supported image checksums, gocryptfs integrity scans and file or key checks as applicable. Metadata backups exclude payloads. `benchmark` measures Lurker workflows across methods.

### 3. Removed actions

#### Consolidated into other actions (6)

| Action | Methods | Replacement |
| --- | --- | --- |
| `addRecipient` | GnuPG | `recipientSet --add` |
| `upgradeKey` | LUKS2 | `changeKey --upgrade-kdf` |
| `resetPassword` | gocryptfs, Cryptomator³ | `changeKey --recovery-key` |
| `checkBackup` | Methods supporting `metadataBackup` | `check --backup` |
| `checkRecipient` | age, GnuPG, CMS | `check --recipient` |
| `checkKey` | age, GnuPG, CMS | `check --private-key` |

#### Excluded from the CLI (7)

| Action | Methods | Reason |
| --- | --- | --- |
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
| [tools/](../tools/) | [Development tools](../tools/README.md) for setup, builds and package tests |
| [tools/lurker-env/](../tools/lurker-env/README.md) | Env command center, setup workers, independent Ansible playbook and [site settings](../tools/lurker-env/conf/examples/site.toml) |
| [tools/lurker-build/](../tools/lurker-build/README.md) | Build command center, source checks, private backends, packaging and [site settings](../tools/lurker-build/conf/examples/site.toml) |
| [tools/lurker-test-suites/](../tools/lurker-test-suites/) | Package tests, [case descriptions](../tools/lurker-test-suites/src/lurker_lab/suites/planning/inventory.json), [fixtures](../tools/lurker-test-suites/fixtures/) and [templates](../tools/lurker-test-suites/templates/) |
| `DIRECTIVES/` | Markdown instructions, specifications, open plans and roadmap |
| [docs/qa/](qa/) | Generated [test case inventory](qa/TEST_CASES.html) |
| [docs/research/](research/) | Engineering studies and inactive source and patch samples |

## Development tools

[Environment setup](../DIRECTIVES/ENVIRONMENT_SETUP/README.md) · [Build and packaging](../DIRECTIVES/BUILD_AND_PACKAGING/README.md) · [Test suites](../DIRECTIVES/TEST_SUITES/README.md)

Use Python 3.11 or later. The [Lurker Env quick start](../tools/lurker-env/README.md#start-here)
covers its dependencies, terminal dashboard and web app. The first host
addition creates `tools/lurker-env/conf/site.toml`. The CLI and both
dashboards share the inventory, job history and per-host controls.

For Build, follow the [quick start](../tools/lurker-build/README.md#first-use) and configure
`tools/lurker-build/conf/site.toml`.
For [Test Suites](../tools/lurker-test-suites/README.md#get-started), configure
`tools/lurker-test-suites/conf/site.toml` with the SSH aliases and package
paths used by Build. Use `--config PATH` to override a tool's default.
Run each launcher from the repository root. These commands show the
available options without contacting any hosts.

```sh
uv run --locked --project tools/lurker-env tools/lurker-env/lurker_env.py --help
uv run --locked --project tools/lurker-build tools/lurker-build/lurker_build.py --help
uv run --locked --project tools/lurker-test-suites tools/lurker-test-suites/lurker_test.py --help
```

Setup prepares the hosts.
Build produces the packages. QA accepts existing packages and can test them repeatedly.
Use `./tools/lurker-build/lurker_build.py validate` for [source checks](../DIRECTIVES/BUILD_AND_PACKAGING/CHECKS.md#source-validation) on the configured hosts.

For Python imports from the checkout, use `PYTHONPATH=tools/lurker-env/src`
for Env, `PYTHONPATH=tools/lurker-build/src` for Build and
`PYTHONPATH=tools/lurker-test-suites/src` for Test Suites.
Each tool has its own `src/` and `tests/`.

## License

This project is licensed under the GNU General Public License v3.0 only. See [LICENSE](../LICENSE).
