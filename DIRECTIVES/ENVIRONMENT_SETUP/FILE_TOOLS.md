# Single-file encryption toolchains

The CLI embeds age. Install GnuPG and a compatible OpenSSL executable and libcrypto for the GnuPG and CMS cases. Select the tools under the same login environment as the installed CLI. Keep the user's own keys outside test fixtures.

| Host | GnuPG and OpenSSL selection |
| --- | --- |
| Arch Linux | Install `gnupg` and `openssl` with pacman. |
| Debian, Ubuntu | Install `gnupg` and `openssl` with APT. Provide gpg-agent and a terminal pinentry for interactive tests. |
| Fedora | Install `gnupg2` and `openssl` with DNF. |
| openSUSE Leap | Use the distribution GnuPG and OpenSSL packages through Zypper. Check the selected build's PQ capabilities. |
| Gentoo | Use Portage `app-crypt/gnupg` and `dev-libs/openssl`. |
| FreeBSD | Install `gnupg` with pkg. Use a compatible native OpenSSL and matching library. |
| NetBSD | Install pkgsrc `gnupg2`. Check `/usr/pkg/bin` and the native OpenSSL and library selection. |
| OpenBSD | Use `gnupg` and OpenSSL 3.6 or later for CMS ML-KEM. Select a compatible executable and its matching libcrypto. If several branches are installed, check the selected path and the CMS operations with Doctor. |
| DragonFly BSD | Use the native GnuPG and OpenSSL packages. If setup reports either CMS ML-KEM capability as blocked, provide a compatible OpenSSL 3.6 or later with its matching libcrypto in a separate installation directory. Set `hosts.dragonflybsd.tools.openssl` to its absolute executable path in the site file and run setup again. |
| macOS | Use Homebrew GnuPG and OpenSSL. Select the executable in the installed openssl@3 or openssl@4 prefix and matching libcrypto. |

On DragonFly BSD, inspect the final package plan after archive download and conflict checks. The `openssl41` 4.1.1 archive and the native `openssl` package both contain `/usr/local/bin/openssl`. If the package manager proposes removals, cancel the transaction. Keep the system installation and use a separate installation directory for the CMS provider.

Run `openssl info -modulesdir` with the selected executable. For a separate installation, check that the command reports its own module directory. Lurker uses the reported directory and the executable location to find libcrypto. Keep the executable and libcrypto in the same installation.

Before E04 and E05, check that `file.gnupg-pq` is ready. The probe creates a key with the `pqc` profile, encrypts to that recipient, and restores the original bytes. If the native package blocks this check, install a compatible GnuPG in a separate directory and select it with [`hosts.ID.tools.gpg`](INVENTORY.md). Keep the system GnuPG package and run Apply and Verify with the separate provider.

Verify the actual GnuPG recipient and passphrase modes and CMS provider operations with an isolated keyring and generated credentials. The [file cases](../TEST_SUITES/FILE_CRYPTO.md) define the expected results and per-backend prerequisite handling.
