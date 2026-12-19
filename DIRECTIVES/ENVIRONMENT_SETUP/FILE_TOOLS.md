# Single-file encryption toolchains

The CLI embeds the age library. Setup uses the separate `age` and
`age-keygen` commands as independent references for its
[interoperability probe](../../tools/common/src/lurker_lab/common/checks/age_probe.py).
End users need neither command for Lurker's age operations.

Use the latest supported stable GnuPG and OpenSSL packages for the target
under the same login environment as the installed CLI. These tools are
optional for users of other methods. Keep real keys outside test fixtures.

Setup uses installed GnuPG and OpenSSL 3 or newer with matching libcrypto.
Explicit site paths take precedence. Select only [supported sources](../SPECS/DEVELOPMENT.md#encryption-sources).
Apply does not build private PQ providers.
It updates managed aliases that previously selected those providers.

The probes check GnuPG passphrase and CMS shared credentials for readiness.
They also record GnuPG's `--require-pqc-encryption` and protected key support
and OpenSSL CMS's ML-KEM operations. Missing PQ support blocks only the
[dedicated recipient cases](../TEST_SUITES/FILE_CRYPTO.md).

| Host | GnuPG and OpenSSL selection |
| --- | --- |
| Arch Linux | Install `gnupg` and `openssl` with pacman. |
| Debian, Ubuntu | Install `gnupg` and `openssl` with APT. Provide gpg-agent and a terminal pinentry for interactive tests. |
| Fedora | Install `gnupg2` and `openssl` with DNF. |
| openSUSE | Use the distribution GnuPG and OpenSSL packages through Zypper. |
| Gentoo | Use Portage `app-crypt/gnupg` and `dev-libs/openssl`. |
| FreeBSD | Install `gnupg` with pkg. Use a compatible native OpenSSL and matching library. |
| NetBSD | Install pkgsrc `gnupg2`. Check `/usr/pkg/bin` and the native OpenSSL and library selection. |
| OpenBSD | Use `gnupg` and the OpenSSL package. The 3.5 branch supports classical CMS recipients. The 4.0 port supplies `/usr/local/bin/eopenssl40` for the ML-KEM cases. |
| DragonFly BSD | Keep the native GnuPG and OpenSSL packages. Use only a compatible platform-supported provider for ML-KEM tests. |
| macOS | Use Homebrew GnuPG and OpenSSL. Select the executable in the installed openssl@3 or openssl@4 prefix and matching libcrypto. |

If an alternate provider would remove or replace a required system
package, cancel the transaction. Use a supported parallel installation
when available. Otherwise report the missing capability only for its
dependent cases.

Run `openssl info -modulesdir` with the selected executable. For a separate installation, check that the command reports its own module directory. Lurker uses the reported directory and the executable location to find libcrypto. Keep the executable and libcrypto in the same installation.

Before E04 and E05, check that `file.gnupg-pq` is ready. The probe creates a key with the `pqc` profile, encrypts to that recipient, and restores the original bytes. To select a separate installation explicitly, set [`hosts.ID.tools.gpg` or `hosts.ID.tools.openssl`](INVENTORY.md) to the absolute executable path and run Apply and Verify.

Verify the actual GnuPG recipient and passphrase modes and CMS provider operations with an isolated keyring and generated credentials. The [file cases](../TEST_SUITES/FILE_CRYPTO.md) define the expected results and per-backend prerequisite handling.
