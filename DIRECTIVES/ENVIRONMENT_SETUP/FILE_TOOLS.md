# Single-file encryption toolchains

The CLI embeds age. Install GnuPG and a compatible OpenSSL executable and libcrypto for the GnuPG and CMS cases. Select the tools under the same login environment as the installed CLI. Keep the user's own keys outside test fixtures.

Missing post-quantum support blocks only the operations and tests that
require it. Keep GnuPG recipient support and the OpenSSL 3.6 minimum for
CMS certificate encryption out of baseline package resolution and vault
readiness. Do not require a private provider build to prepare vaults.

**Current tooling.** Apply still probes both backends during general setup.
The OpenBSD profile still sets a global OpenSSL 3.6 minimum. These checks
can block setup even when vault prerequisites are available.

Apply checks for GnuPG's `--require-pqc-encryption`, Kyber key protection
(2.5.14 and later) and OpenSSL CMS's `-recip_kdf`. For missing features it builds the corresponding
[pinned provider](../../tools/environment/src/lurker_lab/environment/crypto_sdk.py)
under `CACHE_ROOT/sdks` as the login user. GnuPG uses the bundled Unix sources
and a native pinentry. OpenSSL uses its own shared libraries and module directory.
The system packages stay in place. Explicit site paths take precedence. Verify
and the package tests can use the cached tools without building anything.

| Host | GnuPG and OpenSSL selection |
| --- | --- |
| Arch Linux | Install `gnupg` and `openssl` with pacman. |
| Debian, Ubuntu | Install `gnupg` and `openssl` with APT. Provide gpg-agent and a terminal pinentry for interactive tests. |
| Fedora | Install `gnupg2` and `openssl` with DNF. |
| openSUSE Leap | Use the distribution GnuPG and OpenSSL packages through Zypper. Check the selected build's PQ capabilities. |
| Gentoo | Use Portage `app-crypt/gnupg` and `dev-libs/openssl`. |
| FreeBSD | Install `gnupg` with pkg. Use a compatible native OpenSSL and matching library. |
| NetBSD | Install pkgsrc `gnupg2`. Check `/usr/pkg/bin` and the native OpenSSL and library selection. |
| OpenBSD | Use `gnupg`. CMS certificate encryption requires OpenSSL 3.6 or later. Query all branches with `pkg_info -a -Q openssl`. The 4.0 port supplies `/usr/local/bin/eopenssl40` alongside the 3.5 branch. |
| DragonFly BSD | Keep the native GnuPG and OpenSSL packages. Use the private CMS provider when the system version lacks ML-KEM. |
| macOS | Use Homebrew GnuPG and OpenSSL. Select the executable in the installed openssl@3 or openssl@4 prefix and matching libcrypto. |

On DragonFly BSD, inspect the final package plan after archive download and conflict checks. The `openssl41` 4.1.1 archive and the native `openssl` package both contain `/usr/local/bin/openssl`. If the package manager proposes removals, cancel the transaction. Keep the system installation and use a separate installation directory for the CMS provider.

Run `openssl info -modulesdir` with the selected executable. For a separate installation, check that the command reports its own module directory. Lurker uses the reported directory and the executable location to find libcrypto. Keep the executable and libcrypto in the same installation.

Before E04 and E05, check that `file.gnupg-pq` is ready. The probe creates a key with the `pqc` profile, encrypts to that recipient, and restores the original bytes. To select a separate installation explicitly, set [`hosts.ID.tools.gpg` or `hosts.ID.tools.openssl`](INVENTORY.md) to the absolute executable path and run Apply and Verify.

Verify the actual GnuPG recipient and passphrase modes and CMS provider operations with an isolated keyring and generated credentials. The [file cases](../TEST_SUITES/FILE_CRYPTO.md) define the expected results and per-backend prerequisite handling.
