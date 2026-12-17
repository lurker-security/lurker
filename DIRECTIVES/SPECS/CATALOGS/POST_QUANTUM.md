# Post-quantum support

The tables cover the [stable Lurker catalog](README.md) on the latest stable
OS releases with current official packages. They include Debian `contrib`,
Homebrew on macOS and components shipped with Lurker. They exclude the AUR,
third-party repositories, testing branches and private development builds.

**December 2026** · Arch Linux, Debian 13, Ubuntu 26.10, Fedora 45,
openSUSE 16.1, Gentoo stable, macOS 27, FreeBSD 15.2, OpenBSD 8.0,
NetBSD 11.1 and DragonFly BSD 6.4.2.

**Legend**

- **✓** Lurker can encrypt to a post-quantum public key.
- **△** Partial support or a package limitation. Superscripts link each caveat to a numbered note.
- **○** The method is available, but the packaged provider lacks PQ recipient encryption.
- **S** Symmetric encryption with a password or keyfile. The method has no public-key recipient step.
- **`-`** Lurker does not offer this method on the platform.

The tables describe key protection. They do not rate the quantum
resistance of symmetric ciphers.

## Vault encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| VeraCrypt | S | S | S | S | S | S | S | S | S | - | S |
| LUKS2 | S | S | S | S | S | S | - | - | - | - | - |
| LUKS1 | S | S | S | S | S | S | - | - | - | - | S |
| Apple Encrypted Disk Image | - | - | - | - | - | - | S | - | - | - | - |
| APFS Encrypted | - | - | - | - | - | - | S | - | - | - | - |
| GELI | - | - | - | - | - | - | - | S | - | - | - |
| softraid CRYPTO | - | - | - | - | - | - | - | - | S | - | - |
| softraid RAID1C | - | - | - | - | - | - | - | - | S | - | - |
| CGD | - | - | - | - | - | - | - | - | - | S | - |

[Vault profiles](VAULTS.md) specify which credentials each method accepts.
Both Linux VeraCrypt privilege modes use the same encryption profile.

## Directory encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| gocryptfs | S | S | S | S | S | S | S | S | - | - | - |
| CryFS 1.x | S | S | S | S | S | S | S | S | S | S | - |
| Cryptomator | S | S | S | S | S | S | S | S | - | - | - |
| PEFS | - | - | - | - | - | - | - | S | - | - | - |

On DragonFly BSD the [directory engines](FOLDERS.md#experimental-dragonfly-bsd-paths)
require writable FUSE from the 6.5 development kernel.

## Single-file encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| age | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GnuPG (OpenPGP) | ○ | ○ | ○ | ○ | △¹ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenSSL CMS | ✓ | ○ | ✓ | ✓ | ○ | ○ | ✓ | ✓² | △³ | ✓² | △⁴ |

Lurker embeds age on all eleven platforms. GnuPG 2.4 lacks
`--require-pqc-encryption`. OpenSSL 3.5 lacks ML-KEM support in CMS.
Where **○** appears, users can still encrypt with shared credentials.

1. **openSUSE** ships GnuPG 2.5.5. It exposes the PQ option but fails
   protected Kyber key generation. GnuPG 2.5.14 adds the required agent support.
   https://lists.gnupg.org/pipermail/gnupg-announce/2025q4/000499.html
2. **FreeBSD and NetBSD** have working OpenSSL 3.6.5 packages. Upstream
   public security support for 3.6 ended on 1 November 2026. FreeBSD also
   offers `openssl41`, which conflicts with other OpenSSL ports.
   https://openssl-library.org/post/2026-11-01-eol34-36/
   https://raw.githubusercontent.com/freebsd/freebsd-ports/main/security/openssl41/Makefile
3. **OpenBSD** supplies `/usr/local/bin/eopenssl40`. Setup selects it
   explicitly. The [CLI resolver](../../../lurker/crates/lurker-core/src/file_crypto/cms.rs)
   checks `openssl` and `eopenssl` and can miss the versioned executable.
4. **DragonFly BSD** offers `openssl40` with CMS ML-KEM, but it conflicts
   with the default `openssl` 3.5 package. The default installation lacks
   PQ certificate encryption.
   https://raw.githubusercontent.com/DragonFlyBSD/DPorts/master/security/openssl40/Makefile

<details>
<summary>Package versions checked in December 2026</summary>

These are the platform packages on the [build targets](PLATFORMS.md#stable-installation).
Recheck capabilities after upgrades.

- **GnuPG** · 2.4.7 on Debian, 2.4.9 on Arch, Ubuntu and Fedora, 2.5.5 on
  openSUSE, 2.5.22 on NetBSD and 2.5.24 on Gentoo, macOS, FreeBSD, OpenBSD and
  DragonFly BSD.
- **OpenSSL** · 3.5.0 on openSUSE, 3.5.9 on DragonFly BSD, 3.5.10 on Debian
  and Gentoo, 3.6.5 on FreeBSD and NetBSD, 4.0.3 on Ubuntu and OpenBSD,
  4.0.4 on Fedora and 4.1.1 on Arch and macOS.

</details>

## Recipient requirements

Lurker requires post-quantum cryptography (PQC) for **every public-key
recipient of a newly encrypted file**. If the provider or any recipient
lacks support, Lurker rejects the whole request and leaves the destination
unchanged. It never drops a recipient, switches to a classical key or
falls back to a passphrase alone.

This rule also applies when the user includes a shared credential alongside
public keys. [Shared credentials and decryption](FILES.md#credentials) work
independently of the requirement for new recipients. Vault builds, vault
operations and folder encryption do not require PQC.

- **age** embeds support for hybrid native (`age1pq1…`) and tagged
  (`age1tagpq1…`) recipients. Lurker checks every recipient line in every
  supplied file.
- **GnuPG** receives `--require-pqc-encryption`. Every recipient needs a
  usable PQ encryption subkey, whether supplied by fingerprint or public
  key file.
- **OpenSSL CMS** requires OpenSSL 3.6 or later and matching `libcrypto`
  with CMS support for the recipient's ML-KEM-768 or ML-KEM-1024 X.509
  public key.

## Setup and test coverage

[Environment Setup](../../ENVIRONMENT_SETUP/FILE_TOOLS.md) checks GnuPG's
PQC option and agent support, and OpenSSL CMS's `-recip_kdf` option.
It verifies the selected tools and matching libraries with disposable
credentials. Apply can supply [private builds](../../../tools/environment/src/lurker_lab/environment/crypto_sdk.py)
for testing without replacing system packages.

Missing PQC must block only dependent cases. General Apply probes and
OpenBSD's package minimum can still block setup even when vault
prerequisites are available.

The [installed CLI cases](../../TEST_SUITES/FILE_CRYPTO.md) check each
recipient type separately.

- **age** uses `file.age-pq` to check external tools for interoperability.
  E02 checks two hybrid recipients and rejects a classical recipient.
- **GnuPG** uses `file.gnupg-pq` to check protected key generation, encryption
  and decryption. E04 covers fingerprints and public files. E05 adds a
  passphrase file and requires `file.gnupg-passphrase`.
- **OpenSSL CMS** requires `file.cms-shared`, `file.cms-mlkem-768` and
  `file.cms-mlkem-1024` for E07 and E08. E07 covers both certificate types.
  E08 adds a passphrase and shared AES key.

E01, E03 and E06 check shared credentials independently. CMS shared
credentials use the [OpenSSL 3.0 minimum](../../TEST_SUITES/RECIPES.md#host-version-policy).
