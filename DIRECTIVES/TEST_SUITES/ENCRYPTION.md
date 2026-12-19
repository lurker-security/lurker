# Encryption support cases

Use the [support catalog](../SPECS/CATALOGS/README.md) for release scope.
These case lists include retained experiments. Run only eligible methods.

Exercise one selected encryption method per fixture. For disk methods run V01, V04–V10 on the admitted source kinds. For directory methods run V02 and the applicable credential, lifecycle and worker checks on an unencrypted native filesystem. V09 inspects the configured cipher and key derivation. Use the [vault](../SPECS/CATALOGS/VAULTS.md) and [folder](../SPECS/CATALOGS/FOLDERS.md) profiles for exact parameters and the linked host profile for permissions and credential combinations.

| Build hosts | Disk/container cases | Directory cases |
| --- | --- | --- |
| [Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap, Gentoo](platforms/LINUX.md) | LUKS2, LUKS1, VeraCrypt (privileged and login-user file route) | gocryptfs, CryFS, Cryptomator |
| [macOS](platforms/MACOS.md) | Apple encrypted image, APFS encrypted volume, VeraCrypt | gocryptfs, CryFS, Cryptomator |
| [FreeBSD](platforms/FREEBSD.md) | GELI, VeraCrypt | PEFS, gocryptfs, CryFS, Cryptomator |
| [NetBSD](platforms/NETBSD.md) | CGD | CryFS |
| [OpenBSD](platforms/OPENBSD.md) | softraid CRYPTO, two-member RAID1C, VeraCrypt | CryFS |
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | LUKS1, VeraCrypt | Inactive pending writable FUSE and packaged engines |

Run the [individual file cases](FILE_CRYPTO.md) for age, GnuPG and OpenSSL CMS on all eleven hosts. Use a regular input file in the test workspace. Record missing external-tool capabilities against their dependent cases. Apply [frontend](FRONTENDS.md) and [recovery](REGRESSION.md) cases using their specified default method.
