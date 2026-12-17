# Folder encryption

A folder vault encrypts a directory on an existing filesystem. It has no
inner filesystem or volume size. See [mount supervision](../FOLDER_SUPERVISION.md)
for close and recovery behavior.

## Directory create profiles

- gocryptfs 2.7: native AES-256-GCM contents, EME names and HKDF; explicit scrypt `N=2^16` for password wrapping.
- CryFS stable 1.0.3: AES-256-GCM, 16384-byte blocks and the stable upstream scrypt configuration. CryFS 2.x alpha is excluded.
- DragonFly CryFS uses administrator authorization for the trusted private engine,
  retaining upstream key allocation and memory locking. Stock libfuse's inherited
  descriptor interface shares the existing native held-target mount/close path.
  Creation initializes in protected root storage and reuses the shared invoking-user
  publication code; the published vault is private to that account. Upstream
  integrity state persists per caller under `/var/db/lurker-cryfs/`. Block-publication
  durability and the 180-second startup allowance remain enabled. No custom locked
  allocator/bootstrap is included. Verify the packaged lifecycle separately.
- NetBSD CryFS uses host-provided base ReFUSE API 29/puffs as the login user.
  An administrator must enable native user mounts and grant scoped device
  access; Lurker checks these prerequisites before changing vault data and never
  configures them automatically. The host libraries also require the native
  permission corrections documented in `DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md`: puffs access
  ABI version 1 and ReFUSE access policy version 2. The CGD NTFS adapter requires
  puffs version 1 and perfuse access-cache version 1; exFAT/ext4 require the
  ReFUSE contract, with explicit `default_permissions` for ext4. Core checks
  administrator-controlled native providers and capability-symbol ownership
  before the affected create/mount operation. The current resolver requires
  host libraries under `/usr/lib`. A private provider must preserve these
  checks for every consumer without replacing base libraries.
  Native fsid and process birth identities govern
  session ownership. Ordinary PDF persistence and credential/duplicate/busy
  controls pass, but base ReFUSE rejects shared writable mappings, so SQLite WAL
  remains unsupported. Do not weaken cache or durability behavior to hide that
  host limitation. Packaged and full backing-filesystem qualification remain
  separate gates.
- OpenBSD CryFS uses its native base FUSE through administrator authorization.
  The trusted private engine applies and locks `unveil` after exec using held
  source/mount/state directory descriptors. Ordinary ciphertext/state I/O uses
  the invoking account; root is regained only for native mount setup and dropped
  permanently before filesystem initialization. Creation initializes privately
  and publishes ciphertext as the caller through held directory descriptors.
  Per-caller root-controlled records bind source inode, process birth and kernel
  fsid for discovery and normal close. The fixed CryFS profile is unchanged;
  size, alternate ciphers, keyfiles and replacement remain unsupported.
  Backing-filesystem limitations and final packaged qualification are separate
  from this native integration.
- Cryptomator format 8: upstream `SIV_GCM` suite (AES-SIV names, AES-GCM contents), with upstream scrypt key wrapping.
- FreeBSD Cryptomator uses the private native Java runtime and genuine FreeBSD/amd64
  FUSE3 provider as the login user. It requires managed close protocol 1: a
  correlated native FSID normal-unmount worker receipt and natural FUSE loop
  completion precede adapter/CryptoFS disposal. Busy or uncertain close retains
  the JVM and session. FUSE3 and the fusefs module remain external host
  prerequisites. See the [FreeBSD test profile](../../TEST_SUITES/platforms/FREEBSD.md).
- gocryptfs, CryFS and Cryptomator accept a password and their fixed format profile. They take no size, keyfile, alternate `--cipher` or destructive replacement option. PEFS has a separate native FreeBSD profile and module qualification.
- FreeBSD PEFS: AES-256-XTS with PBKDF2/600000, a verifier chain in `.pefs.db` and profile metadata in `.pefs.conf`; password or binary keyfile. Requires the matching kernel module and native utility. Preserve these metadata files with the encrypted directory.
