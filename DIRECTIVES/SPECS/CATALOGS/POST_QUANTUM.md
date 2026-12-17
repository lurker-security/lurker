# Post-quantum support

The tables cover the [stable Lurker catalog](README.md) on the latest stable
OS releases with current official packages. They include Debian `contrib`,
Homebrew on macOS and components shipped with Lurker. They exclude the AUR,
third-party repositories, testing branches and private development builds.

**December 2026** · Arch Linux, Debian 13, Ubuntu 26.10, Fedora 45,
openSUSE 16.1, Gentoo stable, macOS 27, FreeBSD 15.2, OpenBSD 8.0,
NetBSD 11.1 and DragonFly BSD 6.4.2.

## How to read the tables

**Platform columns** assess confidentiality if someone copies newly
encrypted data today and tries to decrypt it later with a quantum computer.
The ratings assume a secret, independently generated credential for every
unlock route. A weak password or recovery key can defeat a strong cipher.
[Lurker's generator](../../../lurker/crates/lurker-core/src/credentials.rs)
uses 32 random bytes for a passphrase or keyfile.

- **✓** Quantum-resistant under current knowledge for the profile described.
- **△** Conditional support or insufficient evidence. See the notes.
- **○** The method is available, but the indicated operation lacks PQ support.
- **`-`** Lurker does not offer this method on the platform.

## Vault encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| VeraCrypt | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | ✓ |
| LUKS2 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | - | - | - | - |
| LUKS1 | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | - | - | - | ✓ |
| Apple Encrypted Disk Image | - | - | - | - | - | - | △ | - | - | - | - |
| APFS Encrypted | - | - | - | - | - | - | △ | - | - | - | - |
| GELI | - | - | - | - | - | - | - | ✓ | - | - | - |
| softraid CRYPTO | - | - | - | - | - | - | - | - | ✓ | - | - |
| softraid RAID1C | - | - | - | - | - | - | - | - | ✓ | - | - |
| CGD | - | - | - | - | - | - | - | - | - | ✓ | - |

The [vault ratings](VAULTS.md) cover **AES-256** with a strong password
or supported keyfile. These profiles protect the volume key without a
public-key exchange. For AES-XTS, a 512-bit key pair contains two 256-bit
keys. For VeraCrypt and LUKS, the ticks apply to the AES option. Both
Linux VeraCrypt privilege modes use the same encryption profile.

- **Apple Encrypted Disk Image** requests AES-256 from `hdiutil`. Lurker
  does not verify how macOS wraps the image key under the password.
- **APFS Encrypted** delegates encryption to `diskutil`. Lurker does not
  verify the key sizes and wrapping for images or external volumes.
  Internal startup-volume protection cannot establish either rating.

## Directory encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| gocryptfs | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | - | - |
| CryFS 1.x | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - |
| Cryptomator | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | - | - | - |
| PEFS | - | - | - | - | - | - | - | ✓ | - | - | - |

The [directory profiles](FOLDERS.md#directory-create-profiles) use AES-256
for file contents. gocryptfs, CryFS and Cryptomator use scrypt for password
derivation. PEFS uses PBKDF2. On DragonFly BSD the portable engines
require writable FUSE from the 6.5 development kernel.

## Single-file encryption

| Method | Arch | Debian | Ubuntu | Fedora | openSUSE | Gentoo | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| age | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| GnuPG (OpenPGP) | ○ | ○ | ○ | ○ | △¹ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| OpenSSL CMS | ✓ | ○ | ✓ | ✓ | ○ | ○ | ✓ | ✓² | △³ | ✓² | △⁴ |

> **December 2026 release policy**
>
> Stable Lurker neither supports nor requires post-quantum encryption for
> **GnuPG** or **OpenSSL CMS**. Their ratings show what the platform
> packages can do. **age** still requires PQ recipients for new public-key
> encryption.

The symbols assess new public-key encryption. GnuPG 2.4 lacks
`--require-pqc-encryption`. OpenSSL 3.5 lacks ML-KEM support in CMS.
Where **○** appears, the [shared-secret modes](FILES.md#encryption-profiles)
still offer quantum-resistant encryption with a strong random credential.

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

## Note on NSA CNSA 2.0

The NSA's Commercial National Security Algorithm Suite 2.0 specifies
AES-256 for encryption, ML-KEM-1024 for public-key establishment and
SHA-384 or SHA-512 for hashing. A PQ tick does not establish CNSA 2.0
compliance or NSA approval.

- **Vaults and directories** match the cipher requirement when they use
  AES-256. Serpent and Twofish fall outside the suite. The native APFS
  key size remains unverified.
- **age** uses hybrid ML-KEM-768 recipients and ChaCha20-Poly1305 for data.
  Neither matches the corresponding CNSA 2.0 requirement.
- **GnuPG** with `--require-pqc-encryption` enforces AES-256 and PQ
  recipients but accepts subkeys other than ML-KEM-1024.
- **OpenSSL CMS** uses AES-256-GCM and accepts ML-KEM-768 or ML-KEM-1024.
  Only the latter matches the key establishment requirement. Even then,
  the [tested CMS profile](../../TEST_SUITES/FILE_CRYPTO.md#e07-implementation-and-tool-controls)
  uses HKDF-SHA256. The draft CNSA 2.0 S/MIME profile specifies HKDF
  with SHA-384 or SHA-512.

## Recipient requirements

The current CLI still requires post-quantum cryptography (PQC) for all
three backends when encrypting to public keys. GnuPG and OpenSSL CMS
therefore differ from the [release policy](#single-file-encryption).
If the provider or any recipient
lacks support, Lurker rejects the whole request and leaves the destination
unchanged. It never drops a recipient, switches to a classical key or
falls back to a passphrase alone.

This rule also applies when the user includes a shared credential alongside
public keys. [Shared credentials and decryption](FILES.md#credentials) work
independently of the requirement for new recipients. Vault builds, vault
operations and folder encryption do not require PQC.

- Lurker embeds **age** on all eleven platforms and accepts hybrid native
  (`age1pq1…`) and tagged (`age1tagpq1…`) recipients. Lurker checks every
  recipient line in every supplied file.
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

## References

- NIST guidance on quantum attacks against AES
  https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs
- NSA CNSA 2.0 algorithms and parameters
  https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf#page=3
- age format and recipient types
  https://age-encryption.org/v1
- GnuPG public-key encryption requirements
  https://www.gnupg.org/documentation/manuals/gnupg/Compliance-Options.html
- CNSA 2.0 S/MIME profile draft
  https://datatracker.ietf.org/doc/html/draft-becker-cnsa2-smime-profile-06
