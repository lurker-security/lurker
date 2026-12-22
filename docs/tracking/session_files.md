# Files and directories that Lurker creates automatically

The tables group paths by the component that first creates them during
normal use. A directory entry covers its contents. Other components can
write inside that directory. Angle brackets indicate variable path names.

The inventory excludes package contents and destinations that the user
selects. It includes files that installation hooks create or change.

- **Linux** includes Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo.
- **BSD** includes FreeBSD, NetBSD, OpenBSD and DragonFly BSD.
- **All** includes Linux, BSD and macOS.

**Do not delete a file or directory on the basis of its name alone.**
An interrupted operation can leave plaintext, an active mount or recovery
data in a temporary directory. Some files are necessary to unlock a vault.

## Lurker CLI, Desktop, helper and shared core

### Configuration, runtime and persistent data

| Top-level directory | Platform | Use |
| --- | --- | --- |
| `~/.config/lurker/` | All | Desktop appearance, saved only when the user selects a setting |
| `/var/run/lurker/` | FreeBSD | Filesystem initialization and optional shutdown operations |
| `/var/db/lurker/` | NetBSD, OpenBSD | Physical CGD parameters on NetBSD, physical RAID1C descriptors and CryFS integrity data on OpenBSD |
| `/tmp/lurker/` | Linux, BSD | Temporary work and fallback storage |
| `/private/tmp/lurker/` | macOS | Temporary work. The patched XFS formatter can also create this directory. |
| `<DARWIN_USER_CACHE_DIR>/lurker-run/` | macOS | Backend state |
| `<DARWIN_USER_TEMP_DIR>/lurker-session/` | macOS | User session records |
| `$XDG_RUNTIME_DIR/lurker-run/` | Linux, BSD | Fallback for backend state |
| `$XDG_RUNTIME_DIR/lurker-session/` | Linux, BSD | Fallback for session records |

Lurker selects the runtime and session directories independently. If a
system directory is absent, a non-root user can use a private
`$XDG_RUNTIME_DIR`. For root and users without a valid private runtime
directory, the fallback is a private directory under `/tmp/lurker/`.
On macOS, the system supplies the cache and temporary paths for each user.

### Staging directories near user data

| Directory pattern | Location | Operation |
| --- | --- | --- |
| `.lurker-vault-<random>/` | Beside the destination | Linux vault creation |
| `.lurker-bsd-<id>/` | Beside the destination | BSD vault creation |
| `.lurker-raid1c-<id>-<index>/` | Beside each member | OpenBSD RAID1C creation |
| `.lurker-<pid>-<nonce>-<attempt>/` | Beside the destination | macOS vault creation |
| `.lurker-initialize/` | Inside the new encrypted directory | Directory initialization |
| `.lurker-<random>/` | Beside the source file | File shredding |
| `.tmp<random>/` | Beside the backup or restored metadata | LUKS or VeraCrypt header backup, or metadata restoration |

### Files and links

| File pattern | Location and use |
| --- | --- |
| `.lurker-file-<random>` | Beside the output during file encryption or decryption |
| `.lurker-key-<random>` | Beside a new key file |
| `.lurker-<random>` | Beside an output during metadata, signature or export operations |
| `.tmp<random>` | Beside NetBSD CGD parameters during replacement |
| `/var/tmp/.tmp<random>` | Temporary exFAT image on NetBSD |
| `<source>.before-repair` | Backup beside a Linux LUKS source before repair |
| `<image>.cgdparams` | Required parameters beside a NetBSD CGD image |
| `<primary-member>.raid1c.json` | Mirror descriptor beside the primary OpenBSD RAID1C member |
| `.pefs.conf` | Lurker creates this configuration link inside a FreeBSD PEFS directory. |

On NetBSD, `cgdconfig` generates the CGD parameters. Lurker writes the
parameter file. Lurker also creates the temporary exFAT image before
`mkexfatfs` formats it.

## Lurker installation and startup scripts

| Top-level path | Platform | Creator and use |
| --- | --- | --- |
| `/run/lurker-run/` | Linux | Package hook or `systemd-tmpfiles` creates the parent for backend state |
| `/run/lurker-session/` | Linux | Package hook or `systemd-tmpfiles` creates the parent for user session records |
| `/var/run/lurker-run/` | BSD | The Lurker service script creates the parent for backend state |
| `/var/run/lurker-session/` | BSD | The Lurker service script creates the parent for user session records |
| `/usr/local/etc/rc.d/lurker_runtime` | FreeBSD, DragonFly BSD | The installation hook copies the startup script here |
| `/etc/rc.d/lurker_runtime` | NetBSD, OpenBSD | The installation hook copies the startup script here |

Lurker creates private directories for each user ID under the shared
parents. Privileged backend operations use UID 0. Session records belong
to the user who started the operation.

## Lurker adapters and patches in encryption engines

Lurker supplies the code that creates these paths. That code runs in the
engine or its adapter.

| Path pattern | Component | Use |
| --- | --- | --- |
| `.lurker-epoch-<hash>/` | Linux Cryptomator patch | Transaction recovery beside the encrypted file |
| `.lurker-epoch-preparing-<uuid>/` | Linux Cryptomator patch | Transaction preparation beside the encrypted file |
| `.lurker-epoch-<hash>.retired-<uuid>/` | Linux Cryptomator patch | Transaction removal beside the encrypted file |
| `.lurker-<random>.key` | Cryptomator Java adapter | Temporary master key file inside the vault during a credential change |
| `.<name>.tmp-<random>` | CryFS patches | Temporary file beside a state file or encrypted block |
| `/tmp/.veracrypt_aux_mnt-<nonce>/` | FreeBSD and OpenBSD VeraCrypt patch | Auxiliary mount |
| `<Java temporary directory>/lurker-freebsd-close-<random>/` | FreeBSD Cryptomator adapter | Unmount records that remain after a successful unmount |

## Encryption engines and native tools

### Engine data directories

| Top-level directory | Use |
| --- | --- |
| `~/.local/share/cryfs/` | Default CryFS identity and integrity data |
| `$XDG_DATA_HOME/cryfs/` | CryFS data when the user sets a data directory |
| `$CRYFS_LOCAL_STATE_DIR/` | Explicit CryFS state location |
| `~/.gnupg/` | Default GnuPG key store and state |
| `$GNUPGHOME/` | Configured GnuPG home |

The paths for each engine are alternatives. On OpenBSD, Lurker creates
the private directory under `/var/db/lurker/` and sets
`CRYFS_LOCAL_STATE_DIR`. CryFS writes its integrity data there.
GnuPG can share its key store with other applications.

### Metadata inside encrypted directories

| File or directory | Engine and use |
| --- | --- |
| `cryfs.config` | CryFS configuration |
| `gocryptfs.conf` | gocryptfs configuration |
| `gocryptfs.diriv` | gocryptfs directory initialization vector |
| `gocryptfs.longname.*` | gocryptfs entries for long names |
| `masterkey.cryptomator` | Cryptomator master key file |
| `vault.cryptomator` | Cryptomator vault configuration |
| `d/` | Cryptomator encrypted data and metadata |
| `.pefs.db` | FreeBSD PEFS key database |

The Cryptomator adapter asks the Cryptomator library to write the master
key file and initialize the vault. On FreeBSD, `pefs addchain` creates
the key database. Lurker can also replace configuration files, links and
key databases when it restores a metadata backup.

## Filesystem drivers and formatters

These components use directories listed above. On Linux, Lurker creates
the private session directory and opens the filesystem log. The patched
filesystem driver writes the log output and creates the readiness and
shutdown records inside that directory.

On macOS, the patched XFS formatter can create `/private/tmp/lurker/`
if it is absent. It creates a scratch file there and removes the name
while the file is open.

## Operating system services

| File | Creator and use |
| --- | --- |
| `/etc/rc.conf.local` | On OpenBSD, `rcctl` can create or change this shared file when the Lurker installation or removal hook enables or disables the service. |

External programs and operating system services can create additional
caches, logs and temporary files. Their paths depend on the host configuration.
