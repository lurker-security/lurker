# Single-file encryption toolchains

The CLI embeds age. Install GnuPG and a compatible OpenSSL executable and libcrypto for the GnuPG and CMS cases. Select the tools under the same login environment as the installed CLI. Keep the user's own keys outside test fixtures.

Setup uses installed GnuPG and OpenSSL 3 or newer with matching libcrypto.
Explicit site paths take precedence. Apply does not build private PQ providers.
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
| DragonFly BSD | Keep the native GnuPG and OpenSSL packages. Select a separate CMS provider only for ML-KEM tests. |
| macOS | Use Homebrew GnuPG and OpenSSL. Select the executable in the installed openssl@3 or openssl@4 prefix and matching libcrypto. |

On DragonFly BSD, inspect the final package plan after archive download and conflict checks. The `openssl41` 4.1.1 archive and the native `openssl` package both contain `/usr/local/bin/openssl`. If the package manager proposes removals, cancel the transaction. Keep the system installation and use a separate installation directory for the CMS provider.

Run `openssl info -modulesdir` with the selected executable. For a separate installation, check that the command reports its own module directory. Lurker uses the reported directory and the executable location to find libcrypto. Keep the executable and libcrypto in the same installation.

Before E04 and E05, check that `file.gnupg-pq` is ready. The probe creates a key with the `pqc` profile, encrypts to that recipient, and restores the original bytes. To select a separate installation explicitly, set [`hosts.ID.tools.gpg` or `hosts.ID.tools.openssl`](INVENTORY.md) to the absolute executable path and run Apply and Verify.

Verify the actual GnuPG recipient and passphrase modes and CMS provider operations with an isolated keyring and generated credentials. The [file cases](../TEST_SUITES/FILE_CRYPTO.md) define the expected results and per-backend prerequisite handling.
