![Project banner](./assets/readme/banner.png)

# Lurker — Encryption made easy.

**For Linux, MacOS, FreeBSD, OpenBSD, NetBSD and DragonFly BSD.**

Protect disks, containers, directories and individual files with the CLI or the native desktop app. Choose Vault, Directory or File for encryption. [Shredder](docs/usage.md#desktop-app) overwrites one file and optionally deletes it.

## Encryption support

- 🧅 Wraps an encryption tool on your system
- 🥑 Encryption engine included with Lurker
- 🛈 See note below
- ○ — Planned; no qualified implementation
- — Unavailable

### Disk, volume, and container encryption

<table width="100%">
  <thead>
    <tr>
      <th scope="col" align="left" width="10000">Encryption</th>
      <th scope="col" width="1%" nowrap><samp>Linux</samp></th>
      <th scope="col" width="1%" nowrap><samp>MacOS</samp></th>
      <th scope="col" width="1%" nowrap><samp>FreeBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>OpenBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>NetBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>DragonFly&nbsp;BSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>Windows</samp></th>
    </tr>
  </thead>
  <tbody align="center" valign="middle">
    <tr height="60">
      <td align="left">V&#8203;e&#8203;r&#8203;a&#8203;C&#8203;r&#8203;y&#8203;p&#8203;t</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">L&#8203;U&#8203;K&#8203;S&#8203;1</td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"> <sup>🛈</sup></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">L&#8203;U&#8203;K&#8203;S&#8203;2</td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">Apple<br>Encryption</td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left">A&#8203;P&#8203;F&#8203;S<br>E&#8203;n&#8203;c&#8203;r&#8203;y&#8203;p&#8203;t&#8203;e&#8203;d</td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left">G&#8203;E&#8203;L&#8203;I</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left" nowrap>softraid<br>CRYPTO&nbsp;/&nbsp;RAID1C</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left">C&#8203;G&#8203;D</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left">BitLocker</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
  </tbody>
</table>

### Directory encryption

<table width="100%">
  <thead>
    <tr>
      <th scope="col" align="left" width="10000">Encryption</th>
      <th scope="col" width="1%" nowrap><samp>Linux</samp></th>
      <th scope="col" width="1%" nowrap><samp>MacOS</samp></th>
      <th scope="col" width="1%" nowrap><samp>FreeBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>OpenBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>NetBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>DragonFly&nbsp;BSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>Windows</samp></th>
    </tr>
  </thead>
  <tbody align="center" valign="middle">
    <tr height="60">
      <td align="left">g&#8203;o&#8203;c&#8203;r&#8203;y&#8203;p&#8203;t&#8203;f&#8203;s</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
      <td>○</td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">C&#8203;r&#8203;y&#8203;F&#8203;S</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">C&#8203;r&#8203;y&#8203;p&#8203;t&#8203;o&#8203;m&#8203;a&#8203;t&#8203;o&#8203;r</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
      <td>○</td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">securefs</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td>○</td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">P&#8203;E&#8203;F&#8203;S</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
    </tr>
    <tr height="60">
      <td align="left">EFS</td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td><sup>—</sup></td>
      <td>○</td>
    </tr>
  </tbody>
</table>

### Individual-file encryption

<table width="100%">
  <thead>
    <tr>
      <th scope="col" align="left" width="10000">Encryption</th>
      <th scope="col" width="1%" nowrap><samp>Linux</samp></th>
      <th scope="col" width="1%" nowrap><samp>MacOS</samp></th>
      <th scope="col" width="1%" nowrap><samp>FreeBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>OpenBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>NetBSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>DragonFly&nbsp;BSD</samp></th>
      <th scope="col" width="1%" nowrap><samp>Windows</samp></th>
    </tr>
  </thead>
  <tbody align="center" valign="middle">
    <tr height="60">
      <td align="left">a&#8203;g&#8203;e</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">O&#8203;p&#8203;e&#8203;n&#8203;S&#8203;S&#8203;L<br>CMS</td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">G&#8203;n&#8203;u&#8203;P&#8203;G<br>(OpenPGP)</td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
      <td>○</td>
    </tr>
  </tbody>
</table>

The icons show how each platform provides encryption. See the [support catalog](DIRECTIVES/SPECS/CATALOGS/README.md) for the available operations, devices and filesystems. Windows, BitLocker, EFS and securefs remain planned.

OpenBSD and NetBSD exclude exFAT backing for CryFS. FreeBSD uses unmodified upstream CryFS. FreeBSD PEFS excludes NTFS and exFAT. NetBSD CryFS uses the packaged puffs and ReFUSE libraries and requires [user-mount permissions](DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md#cryfs). SQLite WAL remains unsupported.

🛈 DragonFly BSD uses native LUKS1 and the system tcplay library for VeraCrypt. Directory engines require writable FUSE and are absent from the stable package. LUKS1 has limited sudden-power-loss resilience. HAMMER2 has known risks of data loss, stalls on full storage and kernel panics.

## Dependencies

Choose the binary for your stable OS release and architecture. Keep the system up to date, including on rolling distributions. Lurker includes the engines marked 🥑. You can use those methods without installing the corresponding applications. The host still supplies native storage tools, filesystem support and mount permissions. See [installation requirements](docs/usage.md#installation-requirements).

<table width="100%">
  <thead>
    <tr>
      <th align="left" width="22%">OS</th>
      <th align="left" width="26%">Dependencies</th>
      <th align="left" width="26%">Built-in tools</th>
      <th align="left" width="26%">Bundled runtimes</th>
    </tr>
  </thead>
  <tbody>
    <tr>
      <td>Linux</td>
      <td><code>btrfs-progs</code><br><code>cryptsetup</code><br><code>fuse2</code><br><code>fuse3</code><br><code>util-linux</code></td>
      <td></td>
      <td>Java for Cryptomator</td>
    </tr>
    <tr>
      <td>MacOS</td>
      <td><code>macFUSE</code> for VeraCrypt<br><code>FUSE-&#8288;T</code> with the required FSKit helper for directory engines</td>
      <td><code>hdiutil</code>, <code>diskutil</code></td>
      <td>Java for Cryptomator</td>
    </tr>
    <tr>
      <td>FreeBSD</td>
      <td><code>pefs-kmod</code><br>Host FUSE2/FUSE3 libraries and <code>fusefs</code> module</td>
      <td><code>geli</code>, <code>geom</code>, <code>mdconfig</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code>, <code>mount_fusefs</code>, <code>sysctl</code></td>
      <td>Private Java runtime for Cryptomator</td>
    </tr>
    <tr>
      <td>OpenBSD</td>
      <td>—</td>
      <td><code>bioctl</code>, <code>vnconfig</code>, <code>disklabel</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code>, <code>sysctl</code></td>
      <td>—</td>
    </tr>
    <tr>
      <td>NetBSD</td>
      <td><code>fuse-exfat</code> for exFAT<br><code>fuse-ntfs-3g</code> and <code>ntfsprogs</code> for NTFS</td>
      <td><code>cgdconfig</code>, <code>vndconfig</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code></td>
      <td>Private puffs, ReFUSE and perfuse libraries</td>
    </tr>
    <tr>
      <td>DragonFly&nbsp;BSD</td>
      <td>—</td>
      <td><code>cryptsetup</code>, <code>dmsetup</code>, <code>vnconfig</code>, <code>kldload</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code></td>
      <td>—</td>
    </tr>
  </tbody>
</table>

On Linux, creating or mounting a LUKS or VeraCrypt file as the login user requires the [separate filesystem helper](DIRECTIVES/ENVIRONMENT_SETUP/native/linux-userspace/HOST_FILESYSTEM.md). macOS users install and approve the [FUSE runtimes](DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes) separately.

For file encryption, age is included with Lurker. GnuPG requires an installed `gpg`. OpenSSL CMS requires OpenSSL 3 or newer and its matching `libcrypto`. macOS, OpenBSD and DragonFly BSD may require a separate OpenSSL package alongside system LibreSSL. These dependencies are needed only for their respective backends.

## Create. Unlock. Lock.

```bash
lurker create vault.img --size 1GiB
mkdir -p vault
lurker open vault.img vault
lurker close vault.img
```

Vaults and encrypted directories share `open SOURCE MOUNTPOINT` and `close TARGET`. The aliases `mount` and `unmount` do the same, including locking the vault on close. Use `open --no-mount SOURCE` for a vault you only want to unlock.

Lurker chooses the native format for your OS. For VeraCrypt files, specify `--method veracrypt`. Choose a [file vault mode](docs/usage.md#luks-and-veracrypt-file-modes) with `--mode privileged` or `--mode unprivileged`. Linux defaults to privileged LUKS and prefers login-user VeraCrypt when available. See the [26 actions](docs/actions.md).

FreeBSD GELI and VeraCrypt XFS/Btrfs containers and guarded data partitions require the separately installed native guardian and an empty, private mountpoint owned by the login user below administrator-controlled ancestors. VeraCrypt partitions also require the current private backend with native device-cache flush support. See [FreeBSD setup](DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md).

## Generate unlock credentials

Open **Utilities → Generate** in the desktop app to choose the passphrase
length and character sets, save a key file or generate a key pair.
`lurker generatePassphrase` uses 32 random bytes by default and supports
[length and character options](docs/usage.md#credentials-and-luks-keyslots).
`lurker generateKeyFile FILE` saves 32 random bytes in a private file.

## Encrypt and decrypt a file

```bash
lurker encrypt --method age --passphrase my_data encrypted_my_data
lurker decrypt --method age --passphrase encrypted_my_data restored_my_data
```

Choose `--method age`, `--method gnupg` or `--method openssl` (CMS).

- **age** accepts a passphrase or post-quantum public recipient files (`age1pq1…` and `age1tagpq1…`).
- **GnuPG** accepts a passphrase or passphrase file (`--passphrase-file`), one or more OpenPGP fingerprints or public key files, or both types of credential.
- **OpenSSL CMS** uses AES-256-GCM and accepts any combination of a passphrase, a shared AES `--key-file` and compatible X.509 recipient certificates, including RSA and EC.

Only age requires post-quantum recipients. GnuPG and OpenSSL CMS accept classical recipients and offer no post-quantum guarantee.

Repeat `--recipient` for multiple recipients. Use `--private-key` for age or CMS decryption. GnuPG finds the matching private key in its existing setup. Each enrolled credential can decrypt independently.

Each operation takes one file and produces one file. Archiving and compression are outside the file-encryption workflow.

See the [file encryption cases](DIRECTIVES/TEST_SUITES/FILE_CRYPTO.md) and [CLI examples](docs/usage.md#encrypt-and-decrypt-individual-files).

## Filesystems inside encrypted volumes

These are the [stable filesystem options](DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md) for VeraCrypt or native disk and container encryption. Availability depends on the encryption method, device type and installed drivers. [Directory backing limits](DIRECTIVES/SPECS/CATALOGS/FOLDERS.md#backing-filesystem-limits) apply separately.

Check that any required helper or driver is available for your release before choosing a filesystem. [Experimental options](DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths) can use the same stable OS. The catalog also lists candidates that the current packages do not offer.

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD | Windows |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ext4 | ✅ | — | ☑️ | ⚠️ R/O | — | — | ○ |
| Btrfs | ✅ | ☑️¹ | ☑️¹ | — | — | — | ○ |
| XFS | ✅ | ☑️¹ | ☑️¹ | — | — | — | ○ |
| APFS | — | ✅ | — | — | — | — | ○ |
| UFS1 / FFSv1 | — | — | ✅ | ✅ | ✅ | ✅ | ○ |
| UFS2 / FFSv2 | — | — | ✅ | ✅ | ✅ | — | ○ |
| HAMMER2 | — | — | — | — | ☑️² | ✅² | ○ |
| NTFS | ☑️ | ☑️ | ☑️ | ✅ | ☑️³ | — | ○ |
| exFAT | ✅ | ✅ | ✅ | ✅ | ✅ | — | ○ |
| FAT32 | ✅ | ✅ | — | — | ✅ | ☑️ | — |
| ZFS / OpenZFS | ☑️⁴ | ✅ | ✅ | — | ☑️⁴ | — | ○ |

- **✅** Creation and read/write access in the listed scope.
- **☑️** Creation and read/write access with platform, feature or backend restrictions.
- **⚠️ R/O** Automatic read-only access to compatible existing VeraCrypt files. Creation and writes are unavailable.
- **○** Planned. **—** Outside the ordinary options listed here.
- **¹** A separate native guardian is required. macOS supports VeraCrypt regular files only. FreeBSD supports GELI and private VeraCrypt files and guarded data partitions.
- **²** NetBSD requires a [matching module package](DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-hammer2). See the DragonFly BSD reliability warning above.
- **³** NetBSD NTFS uses fixed ownership and permissions. Named ACL changes are unavailable.
- **⁴** Linux OpenZFS requires compatible tools and a module for the stable distribution kernel. Availability varies by distribution. NetBSD reboot tests require graceful pool export.

With the [LUKS worker](lurker/native/linux/luks/README.md) or the private VeraCrypt engine, Linux login-user mode supports regular files with Btrfs, ext4, XFS, NTFS, exFAT or FAT32. DragonFly BSD offers FAT32 for [VeraCrypt file exchange](docs/usage.md#dragonfly-bsd-veracrypt-file-containers). OpenBSD reads a [restricted ext4 profile](DIRECTIVES/SPECS/CATALOGS/FILESYSTEMS.md#openbsd).

[Native qualification](DIRECTIVES/TEST_SUITES/SUPPORT.md) covers specific workflows and does not guarantee recovery after power loss. FreeBSD ordinary reboot tests require the opt-in shutdown service and a correctly sized watchdog. Keep NetBSD CGD recovery parameters with the vault. [NetBSD filesystem checks](DIRECTIVES/SPECS/CATALOGS/README.md#filesystems) remain open for some combinations. macOS reboot and Linux/macOS interoperability remain unqualified.

## Get started

[Usage](docs/usage.md) · [Environment setup](DIRECTIVES/ENVIRONMENT_SETUP/README.md) · [Build and packaging](DIRECTIVES/BUILD_AND_PACKAGING/README.md) · [Test suites](DIRECTIVES/TEST_SUITES/README.md)

[GPL-3.0-only](LICENSE)
