# Files and directories that Lurker creates automatically

This inventory covers the CLI, Desktop, the helper and the encryption engines.
It excludes package contents and destinations that the user selects.
Each directory entry includes all files and subdirectories below it.
Angle brackets indicate a variable part of a path.

- **Linux** includes Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo.
- **BSD** includes FreeBSD, NetBSD, OpenBSD and DragonFly BSD.
- **All** includes Linux, BSD and macOS.

**Do not delete a file or directory on the basis of its name alone.**
An interrupted operation can leave plaintext, an active mount or recovery
data in a temporary directory. Some files are necessary to unlock a vault.

## Configuration, runtime, temporary and persistent directories

| Top-level directory | Platform | Use |
| --- | --- | --- |
| `~/.config/lurker/` | All | Desktop appearance, saved only when the user selects a setting |
| `/run/lurker-run/` | Linux | Backend state, locks, logs and private mounts |
| `/run/lurker-session/` | Linux | User session records |
| `/var/run/lurker-run/` | BSD | Backend state, locks, logs and private mounts |
| `/var/run/lurker-session/` | BSD | User session records |
| `/var/run/lurker/` | FreeBSD | Filesystem initialization and optional shutdown operations |
| `/var/db/lurker/` | NetBSD, OpenBSD | Physical CGD parameters on NetBSD, physical RAID1C descriptors and CryFS integrity data on OpenBSD |
| `/tmp/lurker/` | Linux, BSD | Temporary work and fallback storage |
| `/private/tmp/lurker/` | macOS | Temporary work |
| `<DARWIN_USER_CACHE_DIR>/lurker-run/` | macOS | Backend state |
| `<DARWIN_USER_TEMP_DIR>/lurker-session/` | macOS | User session records |
| `$XDG_RUNTIME_DIR/lurker-run/` | Linux, BSD | Fallback for backend state |
| `$XDG_RUNTIME_DIR/lurker-session/` | Linux, BSD | Fallback for session records |

On Linux and BSD, Lurker uses a private directory for each user ID under
the system runtime and session directories. Privileged backend operations
use UID 0. Session records belong to the user who started the operation.

Lurker selects the runtime and session directories independently. If a
system directory is absent, a non-root user can use a private
`$XDG_RUNTIME_DIR`. For root and users without a valid private runtime
directory, the fallback is a private directory under `/tmp/lurker/`.
On macOS, the system supplies the cache and temporary paths for each user.

## Staging directories near user data

| Directory pattern | Location | Operation |
| --- | --- | --- |
| `.lurker-vault-<random>/` | Beside the destination | Linux vault creation |
| `.lurker-bsd-<id>/` | Beside the destination | BSD vault creation |
| `.lurker-raid1c-<id>-<index>/` | Beside each member | OpenBSD RAID1C creation |
| `.lurker-<pid>-<nonce>-<attempt>/` | Beside the destination | macOS vault creation |
| `.lurker-initialize/` | Inside the new encrypted directory | Directory initialization |
| `.lurker-<random>/` | Beside the source file | File shredding |
| `.lurker-epoch-<hash>/` | Beside the encrypted file | Linux Cryptomator transaction recovery |
| `.lurker-epoch-preparing-<uuid>/` | Beside the encrypted file | Linux Cryptomator transaction preparation |
| `.lurker-epoch-<hash>.retired-<uuid>/` | Beside the encrypted file | Linux Cryptomator transaction removal |
| `.tmp<random>/` | Beside the backup or restored metadata | LUKS or VeraCrypt header backup, or metadata restoration |

## Standalone files

| File pattern | Location and use |
| --- | --- |
| `.lurker-file-<random>` | Beside the output during file encryption or decryption |
| `.lurker-key-<random>` | Beside a new key file |
| `.lurker-<random>` | Beside an output during metadata, signature or export operations |
| `.lurker-<random>.key` | Inside a Cryptomator vault during a credential change |
| `.<name>.tmp-<random>` | Beside a CryFS state file or encrypted block during a write |
| `.tmp<random>` | Beside NetBSD CGD parameters during replacement |
| `/var/tmp/.tmp<random>` | Temporary exFAT image on NetBSD |
| `<source>.before-repair` | Backup beside a Linux LUKS source before repair |
| `<image>.cgdparams` | Required parameters beside a NetBSD CGD image |
| `<primary-member>.raid1c.json` | Mirror descriptor beside the primary OpenBSD RAID1C member |

## Directories that encryption engines manage

| Top-level directory | Use |
| --- | --- |
| `~/.local/share/cryfs/` | Default CryFS identity and integrity data |
| `$XDG_DATA_HOME/cryfs/` | CryFS data when the user sets a data directory |
| `$CRYFS_LOCAL_STATE_DIR/` | Explicit CryFS state location |
| `~/.gnupg/` | Default GnuPG key store and state |
| `$GNUPGHOME/` | Configured GnuPG home |
| `/tmp/.veracrypt_aux_mnt-<nonce>/` | VeraCrypt auxiliary mount on FreeBSD and OpenBSD |
| `<Java temporary directory>/lurker-freebsd-close-<random>/` | FreeBSD Cryptomator unmount records, retained even after a successful unmount |

The CryFS and GnuPG paths are alternatives for each engine. OpenBSD uses
the protected CryFS location under `/var/db/lurker/`. GnuPG can share its
key store with other applications.

## Metadata inside encrypted directories

| File or directory | Engine and use |
| --- | --- |
| `cryfs.config` | CryFS configuration |
| `gocryptfs.conf` | gocryptfs configuration |
| `gocryptfs.diriv` | gocryptfs directory initialization vector |
| `gocryptfs.longname.*` | gocryptfs entries for long names |
| `masterkey.cryptomator` | Cryptomator master key file |
| `vault.cryptomator` | Cryptomator vault configuration |
| `d/` | Cryptomator encrypted data and metadata |
| `.pefs.conf` | FreeBSD PEFS configuration link |
| `.pefs.db` | FreeBSD PEFS key database |

## Files that installation hooks create or change

| File | Platform and action |
| --- | --- |
| `/usr/local/etc/rc.d/lurker_runtime` | FreeBSD and DragonFly BSD install the startup script here |
| `/etc/rc.d/lurker_runtime` | NetBSD and OpenBSD install the startup script here |
| `/etc/rc.conf.local` | On OpenBSD, `rcctl` can create or change this shared file when it enables or disables the service |

External programs and operating system services can create additional
caches, logs and temporary files. Their paths depend on the host configuration.
