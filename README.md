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
      <td><img src="assets/readme/status/onion.png" width="24" align="absmiddle" alt="Wrapper"></td>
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
      <td align="left">Apple&nbsp;Encrypted<br>Disk&nbsp;Image</td>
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
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">C&#8203;r&#8203;y&#8203;F&#8203;S</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
    </tr>
    <tr height="60">
      <td align="left">C&#8203;r&#8203;y&#8203;p&#8203;t&#8203;o&#8203;m&#8203;a&#8203;t&#8203;o&#8203;r</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
      <td>○</td>
      <td>○</td>
      <td><img src="assets/readme/status/avocado.png" width="24" align="absmiddle" alt="Included"></td>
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

The included/wrapper icons identify the encryption integration with native lifecycle coverage, within the tested backend and source-kind scope. They do not qualify every filesystem, physical device, desktop flow or failure scenario. Windows, BitLocker, EFS and securefs remain planned within their approved scope.

CryFS is qualified on all six Unix OSes; OpenBSD and NetBSD exclude exFAT backing. FreeBSD uses unmodified upstream CryFS. FreeBSD PEFS still excludes NTFS/exFAT. NetBSD CryFS uses the packaged puffs and ReFUSE libraries and requires [user-mount permissions](DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md#cryfs). SQLite WAL remains unsupported.

🛈 DragonFly LUKS1 has limited sudden-power-loss resilience. HAMMER2 data-loss, full-storage stall and kernel-panic risks remain documented; ordinary lifecycle/reboot passes do not resolve them. Latest DragonFly directory-engine qualification covers the CLI/helper; GUI storage interaction was excluded.

## Dependencies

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
      <td><code>macFUSE</code> for VeraCrypt<br><code>FUSE-&#8288;T==1.2.9</code> for directory engines</td>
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
      <td>—</td>
      <td><code>cgdconfig</code>, <code>vndconfig</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code></td>
      <td>—</td>
    </tr>
    <tr>
      <td>DragonFly&nbsp;BSD</td>
      <td><code>fusefs-libs</code></td>
      <td><code>cryptsetup</code>, <code>dmsetup</code>, <code>vnconfig</code>, <code>kldload</code>, <code>newfs</code>, <code>mount</code>, <code>umount</code></td>
      <td>Private Java runtime for Cryptomator</td>
    </tr>
  </tbody>
</table>

On DragonFly BSD, directory mounting and closing require administrator authorization. CryFS also runs its engine as root with the upstream allocator. gocryptfs and Cryptomator run their engines as the login user; Cryptomator includes a private Java runtime.

For file encryption, age is included with Lurker. GnuPG requires an installed `gpg`. OpenSSL CMS requires OpenSSL 3 or newer and its matching `libcrypto`. macOS, OpenBSD and DragonFly BSD may require a separate OpenSSL package alongside system LibreSSL. These dependencies are needed only for their respective backends.

## Create. Unlock. Lock.

```bash
lurker create vault.img --size 1GiB
mkdir -p vault
lurker mount vault.img vault
lurker unmount vault
```

Lurker chooses the native format for your OS. For VeraCrypt files, specify `--method veracrypt`. For a LUKS or VeraCrypt regular-file vault, choose **Privileged** or **Unprivileged** beside the method, or pass `--mode privileged` or `--mode unprivileged`. Linux LUKS currently requires Privileged. Linux VeraCrypt prefers the login user when available. macOS uses the login session for VeraCrypt files. The supported BSD vault routes require Privileged. See [vault mode selection](docs/usage.md#choosing-a-vault-mode). See the [39 actions](docs/actions.md).

FreeBSD GELI and VeraCrypt XFS/Btrfs containers and guarded data partitions require the separately installed native guardian and an empty, private mountpoint owned by the login user below administrator-controlled ancestors. VeraCrypt partitions also require the current private backend with native device-cache flush support. See [FreeBSD setup](DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md).

## Generate unlock credentials

Use `lurker generatePassphrase` or the desktop **Generate passphrase** action to create a
passphrase from 32 random bytes. Use `lurker generateKeyFile FILE` to save 32
random bytes in a private file. Supply these credentials when creating a vault
or adding a LUKS keyslot.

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

## Filesystem Tested

Linux, macOS and BSD cells benchmark the filesystem inside VeraCrypt or native OS disk/container encryption. Ticks describe tested Create + Read/Write workflows; reader-only access is marked separately. Directory-encryption backing limits are separate and do not lower these cells. Qualification applies to the recorded disk backend and source kind; it does not certify every combination, every filesystem feature or sudden-power-loss durability. Windows filesystem integration is planned; its cells do not claim current support.

| Filesystem | Linux | macOS | FreeBSD | OpenBSD | NetBSD | DragonFly BSD | Windows |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ext4 | ✅ | ☑️ | ☑️ | ⚠️ R/O | ☑️ | ✅ | ○ |
| Btrfs | ✅ | ☑️¹ | ☑️¹ | — | — | — | ○ |
| XFS | ✅ | ☑️¹ | ☑️¹ | ⚠️ R/O | — | — | ○ |
| APFS | ☑️ | ✅ | ⚠️ R/O | ⚠️ R/O | — | — | ○ |
| UFS1 / FFSv1 | ☑️ | — | ✅ | ✅ | ✅ | ✅ | ○ |
| UFS2 / FFSv2 | ☑️² | ☑️² | ✅ | ✅ | ✅ | — | ○ |
| HAMMER2 | ✅² | — | ☑️² | — | ☑️ | ✅² | ○ |
| NTFS | ☑️ | ☑️ | ☑️ | ✅ | ☑️³ | ✅ | ○ |
| exFAT | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ○ |
| ZFS / OpenZFS | ✅ | ✅ | ✅ | — | ☑️⁴ | — | ○ |

**Legend**

- **✅** Create + Read/Write qualified in the documented scope.
- **☑️** Create + Read/Write qualified with filesystem-feature or disk-backend restrictions. Routine host prerequisites do not lower a cell.
- **⚠️ R/O** Existing filesystem reading qualified; no creation or writes. Ordinary mount selects the available reader automatically, without an access-mode selector or additional notice.
- **○** Planned; no qualified current Lurker implementation.
- **—** No qualified current Lurker workflow. Diagnostic host readers do not establish product support.
- **¹** Separately installed native guardian required. macOS supports VeraCrypt regular-file containers only; FreeBSD supports GELI and private VeraCrypt containers and guarded data partitions. See the [host setup guide](DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md).
- **²** Experimental driver or unresolved reliability limits; successful ordinary workflows are not a reliability certification. macOS UFS2 also refuses directory moves between parents.
- **³** NetBSD NTFS uses fixed caller UID/GID and modes; named ACL changes are unsupported.
- **⁴** NetBSD encrypted ZFS reboot qualification requires configured graceful pool export; direct reboot, crash and stock recovery behavior are not covered.

Linux coverage includes Arch, Debian, Ubuntu, Fedora, openSUSE and Gentoo on their qualified kernel/driver configurations. UFS1 needs a matching write-enabled module; UFS2 needs the corrected experimental userspace driver. HAMMER2 and OpenZFS require compatible kernel/module cohorts. Login-user VeraCrypt does not support APFS, UFS2, HAMMER2 or ZFS.

macOS uses local macFUSE for VeraCrypt and local FUSE-T FSKit for directory engines. Btrfs/XFS do not use the historical VM/network transport and do not support Apple images or physical providers. macOS reboot and the deferred Linux/macOS interoperability work remain unqualified.

FreeBSD APFS and OpenBSD compatible ext4/XFS/APFS use automatic read-only import on VeraCrypt files. See the [reader fixtures](DIRECTIVES/TEST_SUITES/FIXTURES.md).

FreeBSD ordinary-reboot results require the opt-in shutdown service and a correctly sized watchdog; stock shutdown is not qualified. NetBSD CGD requires the recovery parameters. HAMMER2 needs the [matching module package](DIRECTIVES/ENVIRONMENT_SETUP/native/netbsd/README.md#cgd-with-hammer2). The CryFS/PEFS backing restrictions listed above describe directory encryption separately from this disk/container benchmark.

Filesystem drivers and formatters are host prerequisites, separate from included encryption engines. See the [native filesystem cases](DIRECTIVES/TEST_SUITES/FILESYSTEMS.md).

## Get started

[Usage](docs/usage.md) · [Environment setup](DIRECTIVES/ENVIRONMENT_SETUP/README.md) · [Build and packaging](DIRECTIVES/BUILD_AND_PACKAGING/README.md) · [Test suites](DIRECTIVES/TEST_SUITES/README.md)

[GPL-3.0-only](LICENSE)
