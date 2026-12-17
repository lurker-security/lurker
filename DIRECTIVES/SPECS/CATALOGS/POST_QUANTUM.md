# Post-quantum file encryption

Lurker requires post-quantum cryptography (PQC) for **every public-key
recipient of a newly encrypted file**. If the provider or any recipient
lacks support, Lurker rejects the whole request and leaves the destination
unchanged. It never drops a recipient, switches to a classical key or
falls back to a passphrase alone.

This rule also applies when the user includes a shared credential alongside
public keys. [Shared credentials and decryption](FILES.md#credentials) work
independently of the requirement for new recipients. Vault builds, vault
operations and folder encryption do not require PQC.

## Recipient requirements

| Backend | Required for new public-key encryption |
| --- | --- |
| age | The embedded library accepts hybrid native (`age1pq1…`) and tagged (`age1tagpq1…`) recipients. Lurker checks every recipient line in every supplied file. |
| GnuPG | Lurker passes `--require-pqc-encryption` to the installed `gpg`. Every recipient needs a usable PQ encryption subkey, whether supplied by fingerprint or public key file. |
| OpenSSL CMS | OpenSSL 3.6 or later and matching `libcrypto` must support CMS with the recipient's ML-KEM-768 or ML-KEM-1024 X.509 public key. |

## Platform package availability

**December 2026.** Versions below identify the packages on the eleven
[build targets](PLATFORMS.md#stable-installation), excluding private builds
from Environment Setup. **Ready** means the platform tools passed the
recipient round trip. **No** means the listed package lacks the required
capability. Recheck after upgrades. Lurker embeds age on all eleven targets.

| Platform | GnuPG PQ recipients | OpenSSL CMS ML-KEM |
| --- | --- | --- |
| Arch Linux | No · 2.4.9 | Ready · 4.1.1 |
| Debian | No · 2.4.7 | No · 3.5.10 |
| Ubuntu | No · 2.4.9 | Ready · 4.0.3 |
| Fedora | No · 2.4.9 | Ready · 4.0.4 |
| openSUSE Leap | Partial · 2.5.5 | No · 3.5.0 |
| Gentoo | Ready · 2.5.24 | No · 3.5.10 |
| macOS (Homebrew) | Ready · 2.5.24 | Ready · 4.1.1 |
| FreeBSD | Ready · 2.5.24 | Ready · 3.6.5 |
| OpenBSD | Ready · 2.5.24 | Ready · 4.0.3 |
| NetBSD | Ready · 2.5.22 | Ready · 3.6.5 |
| DragonFly BSD | Ready · 2.5.24 | No · 3.5.9 |

- **openSUSE Leap** exposes the GnuPG option but fails protected Kyber key
  generation. GnuPG 2.5.14 adds the required agent support.
  https://lists.gnupg.org/pipermail/gnupg-announce/2025q4/000499.html
- **OpenBSD** supplies `/usr/local/bin/eopenssl40`. Setup selects it
  explicitly. The [CLI resolver](../../../lurker/crates/lurker-core/src/file_crypto/cms.rs)
  checks `openssl` and `eopenssl` and can miss the versioned executable.
- **FreeBSD and NetBSD** supply working OpenSSL 3.6.5 packages. Upstream
  public security support for the 3.6 series ended on 1 November 2026.
  https://openssl-library.org/post/2026-11-01-eol34-36/

## Setup and test coverage

[Environment Setup](../../ENVIRONMENT_SETUP/FILE_TOOLS.md) checks GnuPG's
PQC option and agent support, and OpenSSL CMS's `-recip_kdf` option.
It verifies the selected tools and matching libraries with disposable
credentials. Apply can supply [private builds](../../../tools/environment/src/lurker_lab/environment/crypto_sdk.py)
for testing without replacing system packages.

Missing PQC must block only dependent cases. General Apply probes and
OpenBSD's package minimum can still block setup even when vault
prerequisites are available.

| Backend | Required checks | [Installed CLI cases](../../TEST_SUITES/FILE_CRYPTO.md) |
| --- | --- | --- |
| age | `file.age-pq` checks external age tools used for interoperability. | E02 checks two hybrid recipients and rejects a classical recipient. |
| GnuPG | `file.gnupg-pq` checks protected key generation, encryption and decryption. E05 also needs `file.gnupg-passphrase`. | E04 covers fingerprints and public files. E05 adds a passphrase file. |
| OpenSSL CMS | E07 and E08 require `file.cms-shared`, `file.cms-mlkem-768` and `file.cms-mlkem-1024`. | E07 covers both certificate types. E08 adds a passphrase and shared AES key. |

E01, E03 and E06 check shared credentials independently. CMS shared
credentials use the [OpenSSL 3.0 minimum](../../TEST_SUITES/RECIPES.md#host-version-policy).
