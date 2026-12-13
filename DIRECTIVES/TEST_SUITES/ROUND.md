# Round procedure

Use the [coordinator requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements).
The [approved interface](SCOPE.md#independent-tools) is
`lurker-test all --config site.toml --packages ./packages`. It is pending implementation.
It accepts [portable native packages](BUILD.md#candidate-reuse-across-runs).
For another run, repeat the command. For interrupted collection, use the original round ID.

Start with [prepared hosts](SCOPE.md). Use the site output directory for this round. The runner checks the assigned hosts directly. It never installs missing prerequisites or requires a previous installer run.

## Current console before migration

The table and command examples below describe the existing implementation.
The current `run` and fresh pilots include builds. Do not use them to test an
existing release. Only the saved-candidate path skips release builds. It still
requires the original checkout inputs and archive. An explicitly selected R05
can still compile a source test. Retain old commands for reference during migration.
Apply the [new plan](IMPLEMENTATION_PLAN.md#migration-order) to all new work.

| Task | Command | Release builds per selected host |
| --- | --- | ---: |
| Run more vault cases, test recovery, or retry a case against a saved release | `pilot --candidate-manifest CANDIDATES_JSON` with the product case options, or the applicable [campaign procedure](CAMPAIGNS.md) | 0 |
| Produce a new package | `pilot` with one named build-and-product selection, without `--candidate-manifest` | 1 scheduled |
| Qualify the full build and product scope | `run` | 1 scheduled once the scope check permits dispatch |
| Continue an interrupted round or read its report | `collect --round ROUND_ID` or `report --round ROUND_ID` | 0 new builds |
| Show every case on every host | `full-report --output-root OUTPUT_ROOT` | 0 |

## Read the all-host report

After collection, open `OUTPUT_ROOT/full-report/index.html`. The coordinator prints the path as `full_report`. The page includes each registered case, even if the run selected only one host. See the [count and selection rules](REPORT.md#all-host-report).

Use the following commands to make an empty page, refresh the site report, combine sites, or show a selection. Use the site output root that contains `pilots` and `rounds`. Give each export its own private destination directory. The tool creates the directory if needed and replaces only its report page.

```sh
lurker-test full-report --destination ./empty-report
lurker-test full-report --output-root OUTPUT_ROOT
lurker-test full-report --output-root SITE_A --output-root SITE_B --destination ./combined
lurker-test full-report --output-root OUTPUT_ROOT --round ROUND_ID --destination ./selected
```

Repeat `--round` to select more runs. This selection excludes standalone records because they have no round ID. Without a selection, the tool reads [campaign and control results](REPORT.md#separate-campaigns-and-controls) from each site.

The command runs offline. It needs no SSH configuration, source checkout or Lurker build. Exit 0 means the page was written. Use the original round report for the test verdict. Keep the input archives private. Review the report before you share it.

## Test an existing candidate

Pass `--candidate-manifest` to `pilot` for the first test of an existing release, for a different case list, and for a retry. Use the same manifest after a change to the test script. The manifest identifies the original package and the installed files. A version string or a path to an installed executable does not supply this evidence.

1. Set `PRODUCT_COMMIT` to the recorded product commit and `CANDIDATES_JSON` to the path of the manifest inside its producing archive. Supply a repository that contains that exact commit. The worker still makes a detached checkout for verified case inputs and scripts. The installed test tool can use a later suite revision. If the verified producing archive has no manifest yet, use the [offline export](#export-the-candidate-manifest).
2. Select one or more named suites, or use `--suite all` for the registered product cases. Repeat `--case` to select case IDs or full case keys. The worker includes the required product cases. Repeat `--candidate-manifest` for disjoint host groups.
3. Start the selected case list with one console command. The worker verifies the existing installation or installs the saved package before the first case. It uses the same release throughout and restores any package changes after the last case. The default plan contains the product cases.
4. Use a fresh fixture for each independent case. A registered worker-crash case such as R03 can run in a regression selection on a supported host. Use the [campaign procedures](CAMPAIGNS.md) for separate full-storage, I/O error, or power-loss tests of the same release. Verify the installation again after a host restart before checking the recovered data. Preserve the lock when cleanup is uncertain.
5. For a retry, start a new pilot with the original manifest and keep the earlier report. To resume the original round, use `collect` with its round ID. A missing or mismatched package blocks the affected host's product tests. Other verified hosts can continue. If the package is missing or mismatched, recover the original verified archive before the retry.

The first command runs the CLI and helper storage cases and the SQLite data test on Debian. The second repeats only S03. Both commands use the same DEB and run zero Lurker builds.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host debian --candidate-manifest CANDIDATES_JSON \
  --suite storage --suite regression --case S03 --case S04 --case R01
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host debian --candidate-manifest CANDIDATES_JSON --suite storage --case S03
```

Select `--suite regression --case R05` to run the bounded-close source control with the same candidate manifest. The worker builds the CLI test binary and runs the specified source test. The release package comes from the manifest.

### Export the candidate manifest

Collection prints the manifest path as `qualification_candidates` when it can publish one. If you have a verified producing archive with sufficient package evidence, export the manifest offline. Keep the manifest in that archive. The test tool reads the producing receipts and the package bytes relative to the manifest's directory. Keep the complete archive when you move it to another coordinator.

```sh
lurker-test candidates --output-root OUTPUT_ROOT/pilots --round PRODUCING_ROUND
```

## Full build qualification

`run` checks the complete qualification scope before SSH. When the catalog is complete, the command resolves the committed revision, prints a round ID, and waits for the report. The CI entry point uses the same command, site file, and exit codes as an operator. A clean clone can use its local HEAD, including a commit absent from the remote repository.

```sh
lurker-test run --config site.toml --repo . --commit HEAD
lurker-test collect --config site.toml --round ROUND_ID
lurker-test report --round ROUND_ID --output-root OUTPUT_ROOT/rounds
```

`collect` resumes observation and evidence transfer for the original worker. `report` renders verified local evidence without SSH. These commands run without prompts, model services, or AI agents.

If the same host boots the same kernel after a worker publishes its terminal receipt, `collect` can still transfer that worker's evidence. It checks the original launch request and observes the existing job. If an unexpected boot change leaves the original job without a terminal receipt, the collector records that it stopped at the boot change. For a planned FreeBSD reboot case, follow the [saved checkpoint procedure](#freebsd-geli-reboot-in-a-round).

## Development runs

The full qualification catalog is not complete. Until it is complete, use an explicit development selection.
Use a fresh build pilot only when you intend to create or qualify a new package. For suites that test the installed product, omitting `--candidate-manifest` selects this mode. Each fresh invocation schedules B01–B06 once per target, even when the product commit and suite match a previous run. The same B05 installation supplies all installed product cases on that host. Multiple `--suite` options, `--suite all`, and `--case` require a candidate manifest. The DragonFly `dragonfly-abi` source selection runs only Y03.

Run this example to build one new DEB and test it with the storage selection. Keep its verified package and manifest for later selections and retries.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit HEAD --host debian --suite storage
```

Replace `debian` with the assigned host ID. Use `--suite file` to plan 23 cases on each host:
B01–B06, S01, E01–E08, three backend variants each for E09 and E10, and two variants for E11.
Use `--suite smoke`, or omit `--suite`, for the original eight-case development selection.
Use `--suite frontend` for the original eight cases plus S02, S05, S08, and Linux and BSD S06 and S07.
This gives thirteen cases on Linux and BSD, and twelve on macOS. The Mac count includes the S07 policy block.
S05 checks the window lifecycle and verifies two readable X11 startup lines. The Mac `frontend` selection runs the window-only case. For full Mac S05, select the native text case with an approved graphical login and a reviewed reference.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host macos --candidate-manifest CANDIDATES_JSON --suite macos-startup --case S05
```

The Mac startup case uses the saved DMG and runs zero Lurker builds. The native Swift probe captures one owned window. See the [startup text procedure](DESKTOP_WINDOW.md#native-macos-startup-text-acceptance) for the approvals, reference, and cleanup checks.
S02 checks the installed helper protocol. S08 checks keyfile and passphrase generation through private capture.
Linux and BSD S07 check the shipping create form, disabled submission, normal cancellation, and native helper execution absence.
The shared Mac policy blocks S07 before the desktop starts. See [the mismatch contract](DESKTOP_CREATE_MISMATCH.md).
Linux and BSD S06 check the installed desktop storage lifecycle, mounted payloads, helper executions, and native release.
Use `--suite regression` for R06 on those hosts. R06 prepares the vault with the CLI, appends data through the desktop, and verifies that data through the CLI.
See [the desktop storage contract](DESKTOP_STORAGE.md) and [the regression profile](REGRESSION.md).
Use `--suite storage` on any assigned host for the original eight cases plus S03 and S04.
S03 runs the installed CLI create, write, close, append, reopen, and verify sequence.
S04 runs the same sequence through private installed-helper JSON requests.
On macOS, both cases use an encrypted Apple disk image with APFS. They use normal open and close operations on the assigned private files.
Both cases require a verified installation and all four frozen storage inputs. B05 supplies the installation in a fresh pilot. Candidate admission supplies it when you pass `--candidate-manifest`. An unavailable input blocks its dependent cases before fixture preparation.
On NetBSD this selection also includes N01. It verifies refusal with the sidecar absent, restores the original sidecar, and checks the reopened file hashes.
Use `--suite bsd-file-storage` for V01 on the default FreeBSD, NetBSD, OpenBSD, or DragonFly file vault. The script verifies the namespace actions and final hashes, checks access for the login user and an unrelated account, and records the optional filesystem features before the final close.
On FreeBSD, use this selection for separate GELI and VeraCrypt files with UFS1, UFS2, ext4, HAMMER2, ZFS, exFAT, NTFS, XFS, or Btrfs. The test checks the original encryption provider and native filesystem identity on every open. The [ZFS cases](platforms/FREEBSD.md#v01-zfs-file-vaults) also check pool export after each close. The [XFS and Btrfs cases](platforms/FREEBSD.md#v01-xfs-and-btrfs-file-vaults) check release through the live guardian.
Use `--suite freebsd-device-storage` for all 36 FreeBSD V01 cases in one package cycle. It runs GELI and VeraCrypt on separate files and on assigned data partitions. It covers UFS1, UFS2, ext4, HAMMER2, exFAT, NTFS, ZFS, XFS, and Btrfs. The script blocks each partition case if the site has no eligible idle partition. See the [FreeBSD partition procedures](platforms/FREEBSD.md#v01-xfs-and-btrfs-partitions).
On NetBSD, this selection uses separate CGD files for FFSv1, FFSv2, NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS. On each open it checks the native mount and expected filesystem identity. It also checks the ext4, exFAT, and ZFS filesystem sizes against the original CGD slice before test writes. Use `--suite netbsd-wedge` for N02, V01 with these eight filesystems on an assigned wedge, and V01 with NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS files in one package cycle. Each case retires its fixture before the next case starts. The `netbsd` selection also includes the wedge cases.
On OpenBSD, this selection uses separate CRYPTO and VeraCrypt files and separate RAID1C file pairs for FFSv1 and FFSv2. It verifies the original vnodes and filesystem identity on every open. RAID1C also checks the original pair and its descriptor.
On DragonFly BSD, this selection includes V01 LUKS1 on UFS1, HAMMER2, ext4, exFAT, and NTFS, V01 VeraCrypt on HAMMER2, UFS1, FAT32, ext4, exFAT, and NTFS, both Y01 file lifecycles, the Y02 HAMMER2 file, and the Y08 FAT32 exchange case. Y08 verifies geometry, caller ownership, and the fixed file after reopen.
Use `--suite bsd-directory-storage` for V02 on plain backing. FreeBSD uses UFS1, UFS2, ext4, HAMMER2, and ZFS with CryFS, gocryptfs, Cryptomator, and PEFS. FreeBSD also uses exFAT and NTFS with CryFS, gocryptfs, and Cryptomator. DragonFly uses HAMMER2, UFS1, exFAT, ext4, and NTFS with those three engines. NetBSD uses FFSv1, FFSv2, ext4, NTFS, HAMMER2, and ZFS with CryFS. OpenBSD uses FFSv1, FFSv2, and NTFS with CryFS. The same fixed payload and namespace checks run inside the directory vault. The script checks both accounts, records the optional filesystem features, and releases the vault and the backing image.
Use `--suite dragonfly-platform` to run both Y01 file lifecycles, the Y02 HAMMER2 file, the five Y04 gocryptfs backing cases, the Y05 replacement controls, the nine Y06 helper and process-loss cases, the Y08 exchange case, and all three DragonFly R03 CLI cases in one native package cycle. The Y02 file case checks namespace changes and sync, then compares the original DATA filesystem and cluster UUID on each open. Use `--suite dragonfly-device` on a [disposable assigned ATA partition](platforms/DRAGONFLYBSD.md#assigned-data-partition). Each V01 and Y02 partition case requires its matching file case to pass first. V01 runs LUKS1 and VeraCrypt on UFS1, HAMMER2, ext4, exFAT, and NTFS. Y02 uses VeraCrypt with HAMMER2. V02 runs fifteen image cases and three plain HAMMER2 partition cases. The suite blocks the partition cases when it cannot verify an idle assignment.
Use `--suite linux-btrfs` for the V01 and V04–V06 regular-file cases with LUKS2 and kernel-backed VeraCrypt. It also runs V01 with each backend on a suite-owned loop device, and V08 with LUKS2. The cases use Btrfs inside each container.
V01 verifies the native source chain and the final payload. It tests access as an unrelated user and records the Btrfs feature observations.
The VeraCrypt device case checks the loop backing before it sends the fixed quick-format reply. It verifies the same source, both header digests, and native mapper extent on each open. The result applies to the owned test loop.
V04 sends a wrong passphrase only after the first normal close. It verifies that ciphertext is unchanged and no new session remains. It then uses the correct passphrase and verifies the reopened payload.
V05 holds the first vault open. It requests a second open on the original path and on a hard link to the same file. It verifies that each request refuses duplicate ownership and that the first mount and its files remain unchanged.
V06 holds the test worker's current directory inside the vault. It verifies that normal close returns a busy error and preserves the mount and files. It moves the worker out of the vault, releases the directory descriptor, and closes the vault normally.
Use `--suite linux-luks1` on a Linux host for V01 with Btrfs, ext4, and XFS inside separate LUKS1 files. The installed CLI selects LUKS1 and AES at create. V01 checks the original LUKS1 header, the kernel mapper, and the mounted filesystem before each payload phase. It uses automatic discovery for both reopens and verifies access rights and final resource release.
V04–V06 use Btrfs. They check a wrong passphrase, duplicate opens of the source and a hard link, and normal close with a process in the mount. Each case verifies that Lurker preserves the original data. Then it verifies that the original vault can reopen and close.
Use `--suite linux-ext4` on a Linux host for V01 with ext4 inside LUKS2 and kernel-backed VeraCrypt files. The installed CLI selects ext4 at create. The case binds the mounted device to the original ext4 superblock, runs the fixed payload and namespace actions, and checks owner access and unrelated-user denial after reopen. It records the ext4 journal flag, clone and ACL observations.
Use `--suite linux-xfs` for the corresponding XFS file lifecycle. The cases use LUKS2 and kernel-backed VeraCrypt files. Each case checks the original XFS UUID and geometry through the admitted mapper. It records the native log geometry, clone and ACL observations. It verifies the final payload and native release after close.
Use `--suite linux-ntfs` for L04, the V01 LUKS1, LUKS2, and kernel-backed VeraCrypt file cases, and the V02 directory cases on plain NTFS backing. For V01 and L04, the installed CLI creates each encrypted container with NTFS inside. The suite checks the NTFS serial number, the native mapper, the mounted root, and the payload after each open. The login owner can read the payload. The unrelated account must fail to open the root and its files. V01 records the journal, file clone, and access control observations before the final close.
Provide `mkntfs` and a writable kernel `ntfs3` or `ntfs` driver. A host with only the NTFS-3G userspace driver reports a block for this procedure.
Use `--suite linux-exfat` for the V01 LUKS1, LUKS2, and kernel-backed VeraCrypt file cases and the V02 directory cases on plain exFAT backing. For V01, the suite checks the original volume serial, mapper, private mount, file hashes, and release after close. Provide `mkfs.exfat` and the exFAT driver for the running kernel.

Use `--suite linux-hammer2` for V01 on LUKS1, LUKS2, and kernel-backed VeraCrypt. Each backend uses a separate regular file and a disposable loop device. The same selection runs V02 for CryFS, gocryptfs, and Cryptomator on plain HAMMER2. Provide a writable HAMMER2 kernel driver and `newfs_hammer2` in the system tool path. The suite checks the volume checksum, UUID, original mount, payload, and release.
The Linux HAMMER2 driver can report an anonymous superblock device in the mount table and on the held descriptor. Match those two device numbers, the mount ID, and the inode.
For V01, resolve the recorded mount source to the verified writable mapper. Verify the mapper's link to the original image and read its single-volume HAMMER2 header.
For V02, match the recorded mount source to the verified whole loop device. Read the single-volume HAMMER2 header from the original backing image.

Use `--suite linux-zfs` for V01 with LUKS1, LUKS2, or kernel-backed VeraCrypt on a regular file or a disposable loop device. Provide the native OpenZFS module and `zpool`, `zfs`, and `zdb` in the system tool path. The suite verifies one mounted root dataset, the pool and dataset GUIDs, the original block device, and the payload. V02 uses a separate plain file as the only device in its temporary pool. It verifies the pool before ordinary export and checks release before removal.

Use `--suite linux-apfs` for V01 on LUKS1, LUKS2, and kernel-backed VeraCrypt files and owned devices. This selection also runs V02 for the three directory engines on plain APFS. Provide an administrator-approved writable APFS module for the running kernel and `mkapfs`. The test verifies the container checksum, UUID, volume count, native mount, and reopened files.
For Linux APFS, the directory descriptor can report an anonymous volume device.
The native mount table reports the backing block device. Bind both observations
to the held mount ID and inode. Use the backing device in the filesystem source
check and the volume device in the payload descriptor checks.

Use `--suite linux-directory` for V02 on Btrfs, ext4, XFS, exFAT, NTFS, UFS1, UFS2, HAMMER2, OpenZFS, and APFS with CryFS, gocryptfs, and Cryptomator. The suite keeps the plain backing mounted during the three vault opens. It checks all file and namespace actions, caller access, and final resource release. The NTFS backing uses `mkntfs` and the same writable kernel driver requirement as the NTFS file cases. On the default Btrfs backing, the suite also checks V04–V06 refusals and reads the V09 format and key wrapping parameters for all three directory engines.
Use `--suite storage-options` for V08 on Linux or BSD. The installed CLI creates a default file container. On the closed file, request a mount with `--readonly`. On a separate empty directory, request directory creation with an inner filesystem option. Require the specified errors, zero credential prompts, unchanged files, and unchanged native storage.
On BSD, this selection also runs V04 for each default directory route. Close the vault and try one wrong passphrase. Check that the CLI refuses the request, the original directory stays in place, and no mount or session remains. Open the vault with the correct passphrase and verify the original data.
For BSD V05, keep the vault open. Request a second mount at a separate empty directory. Use the original source path first, then a symbolic link to the same source. Check that both requests fail and the original mount and files stay the same.
For BSD V06, hold a process inside the open directory vault. Check that normal close reports a busy mount and preserves the mount, session, and files. Move the process out and release its directory descriptor. Close the vault, then open it again and check the data.
On BSD, the same selection also runs V07 on the default file and directory routes. The installed CLI must refuse to create a vault at the existing test path. The test verifies the original bytes, owner, and mode and checks that no session remains. The RAID1C case uses an existing first member and a second path with no file. It verifies that the second member and the RAID1C descriptor stay absent.
Use `--suite bsd-file-refusals` to run the same BSD file cases by themselves. V04 tests one wrong passphrase on FreeBSD GELI, NetBSD CGD, OpenBSD softraid CRYPTO and RAID1C, DragonFly LUKS1, and VeraCrypt on FreeBSD, OpenBSD, and DragonFly BSD. It checks the original ciphertext and sessions, then opens the vault with its correct passphrase. V05 requests a duplicate open by the source path and a hard link. For RAID1C, it tries a hard link to each member. V06 checks ordinary close on a busy file vault. V05 and V06 use the default file vault on each BSD, OpenBSD RAID1C, and VeraCrypt on FreeBSD, OpenBSD, and DragonFly BSD. V07 exercises each assigned file backend.
The macOS selection lists every planned V04 through V08 refusal and records the shared Mac policy block before each test can create a fixture.
Use `--suite linux-luks-metadata` for Linux V09. Each host runs twelve regular-file cases. The cases cover LUKS1 and LUKS2, AES, Serpent and Twofish, and passphrase and binary keyfile credentials.
The installed CLI creates each LUKS file with Btrfs. The suite reads the closed native header, authenticates the original credential with cryptsetup, and verifies release of the fixture. For the passphrase cases, it also records the verified native format options separately from the stored metadata.
Use `--suite dragonfly-luks1-metadata` for six V09 cases on DragonFly BSD. The installed CLI creates a UFS1 vault with each combination of AES, Serpent, or Twofish and a passphrase or binary keyfile. The suite reads the original LUKS1 header and records its PBKDF2 iteration count. It opens the vault and verifies the original UFS1 filesystem, then closes it and checks that the vnode, mappings, and process references are gone.
Use `--suite dragonfly-disk-metadata` to run the six LUKS1 and six VeraCrypt V09 cases on DragonFly BSD in one package cycle.
Use `--suite linux-veracrypt-metadata` to run twelve Linux V09 cases. The installed CLI creates one VeraCrypt file for each combination of three ciphers, two credential types, and two privilege modes. Cryptsetup authenticates each closed header and records the cipher, SHA-512 key derivation, and header geometry. The suite checks that the ciphertext stays the same, then releases the fixture.
Use `--suite bsd-veracrypt-metadata` for six VeraCrypt V09 cases per host on FreeBSD, OpenBSD, or DragonFly BSD. The installed CLI creates and opens a vault for each combination of AES, Serpent, or Twofish and a passphrase or binary keyfile. FreeBSD and OpenBSD use UFS2. Their installed VeraCrypt helper reports the cipher, XTS key sizes, key derivation function, and format. DragonFly BSD uses HAMMER2. Provide the native `libgcrypt.so.20` for the DragonFly BSD test, which authenticates both headers and records the public format, cipher, key derivation, and payload extent. The suite verifies the original native device and filesystem. It closes the vault normally, checks that both header regions stayed the same, and releases the fixture.
Use `--suite openbsd-softraid-metadata` for the CRYPTO and RAID1C V09 cases. The suite reads the native format, cipher, key sizes, and bcrypt profile from each private file. For RAID1C, it checks the descriptor and both native member identities. It opens the original FFSv2 volume through the installed CLI and checks the native vnodes and mount. After normal close, it checks that the recorded fields stayed the same and that the native resources are gone.
Use `--suite linux-userspace-veracrypt` for the login-user VeraCrypt V01 lifecycle on Btrfs, ext4, XFS, exFAT, NTFS, and FAT32. Provide the host filesystem helper, FUSE, and the formatter for the inner filesystem. Each case verifies the original decrypted filesystem, the file and namespace actions, both account checks, and normal close. The selection also runs V04–V06 on Btrfs. It verifies refusal of a wrong passphrase, refusal of duplicate opens on the original path and a hard link, and refusal of a busy close. It verifies that the protected data remains intact and that the original vault can reopen and close normally.
Use `--suite directory-metadata` for the gocryptfs and Cryptomator V09 cases on Linux, FreeBSD, DragonFly BSD, and macOS. It also runs CryFS V09 on all eleven hosts and PEFS V09 on FreeBSD. It creates a vault on the default native backing and reads the public format and key wrapping parameters. Cryptomator also checks the key file and signature encoding. On OpenBSD and DragonFly BSD, the test uses the native OpenSSL library verified during preflight and the disposable vault's passphrase to authenticate both CryFS configuration layers directly. It records the format, cipher, and block size, then verifies that the configuration hash stayed the same. On the other hosts, CryFS opens the original vault with the installed engine. NetBSD uses the normal PUFFS mount and makes no payload writes. Linux, FreeBSD, and macOS request a read-only mount. The Mac case uses local FSKit. The test checks the cipher and block size, waits for the engine to close, and verifies that the configuration bytes stayed the same. PEFS checks the cipher, declared password iteration count, and verifier file with each credential type. The report excludes key material. The suite verifies that no vault is open, then releases the backing.

Use `--suite macos-images` for the Apple disk image, native APFS, and VeraCrypt V09 cases. The Apple case reads the public AES-256 image header and checks the inner APFS volume through a normal open. The native APFS case verifies that the plain disk image contains a locked, encrypted APFS data volume. It records the native encryption and migration fields, then detaches the original test image. With macFUSE available, the VeraCrypt cases authenticate AES, Serpent, and Twofish images with passphrases and binary keyfiles. They read the native cipher, XTS key sizes, key derivation function, and format fields. They close each vault normally and verify that its two header regions stayed the same.
Use `--suite macos-storage` for V01 on Apple images with APFS, exFAT, ext4, or FAT32, native encrypted APFS images, and VeraCrypt files with Btrfs, XFS, UFS2, exFAT, ext4, or FAT32. For ext4, provide `mkfs.ext4`, `fuse-ext2`, and local FUSE-T FSKit. The VeraCrypt case also uses native macFUSE. This selection also runs V02 on APFS, ext4, exFAT, UFS2, NTFS, and ZFS backing images. Each case checks its original storage, the namespace operations, all five final hashes, login and unrelated-account access, and release after normal close. See the [macOS procedures](platforms/MACOS.md#v02-directory-storage-pilot).
Use `--suite linux-create-refusal` for the Linux V07 file and directory cases. It checks LUKS1, LUKS2, both VeraCrypt privilege modes, CryFS, gocryptfs, and Cryptomator.
The cases verify that create preserves the existing destination and leaves no live lease or session.
Use `--suite policy` on a Linux host for the original eight cases plus four L08 file refusals and one device refusal.
Require the installed host filesystem helper before the file requests. A missing helper cannot prove their filesystem policy.
The device policy runs before helper discovery and has no filesystem-helper prerequisite.
The device request uses `--force` on a fresh owned loop. It gives no physical-device qualification credit.
Use `--suite regression` on Linux or BSD for the original eight cases and the available regression cases for the host.
R01 uses the installed CLI and the default native file backend. It commits one SQLite row, closes and reopens the vault, then commits a second row. After the final reopen, it checks both rows in order and verifies database integrity. The selected host Python must provide `sqlite3`.
On macOS, use `--suite macos-preferences` to run R01 on the default encrypted Apple image. This selection also runs the Mac R02, R07, and R08 cases.
On Linux, R06 uses the CLI to create, write to, and close a default vault. The installed desktop opens that vault, appends through the mount, and closes it normally. The CLI reopens the same vault and verifies the payload. R06 requires the same X11 tools and pinned inputs as S06.
Use `--suite linux-keyslots` on a Linux host for the original eight cases plus four L01 cases.
The two header cases use a private regular file, confirm slot changes and refusals, and authenticate each surviving slot with cryptsetup.
The two mounted cases use ext4 inside LUKS1 and LUKS2 files. Reopen the same payload with each key before removing the original key. Check that the removed key fails and the remaining key opens the original payload.
Use `--suite linux-cross-mode` on a Linux host for the original eight cases plus L02.
L02 uses a fresh VeraCrypt file with ext4. It writes through the login-user mode, reads after a separate reopen in each mode, and requires one owner when both modes try to open the file together.
Provide the installed VeraCrypt tools, `cryptsetup`, `losetup`, writable ext4 support, and the verified Linux filesystem helper.
The running kernel must support FUSE and dm-crypt. The login user needs access to `/dev/fuse` and passwordless sudo for the native loop inspection and privileged mode.
Use `--suite linux-force` on a Linux host for the original eight cases plus the two L03 credential cases. The script creates and replaces a private closed LUKS2 file. It verifies that the old file bytes stay the same and that the new file enters the directory in one rename after the write. It opens the new vault, writes fixed data, and tries the force command while the vault is open. The command must refuse it and preserve the mounted data. The script closes and removes the test fixture.
Use `--suite linux-ufs2-namespace` on a Linux host for the eight base cases, L05 with LUKS2 and the three directory engines, and V01 with LUKS1, LUKS2, and kernel-backed VeraCrypt on separate files and devices.
For each directory case, format a private UFS2 image. Bind the native FUSE process and superblock to that image. Verify each namespace action and all five final digests. Close the vault and release the original UFS2 image and driver.
The file cases use the installed CLI and the corrected UFS2 driver. They check namespace changes, five hashes after the last reopen, and driver exit after normal close. V01 also verifies access for the owner and an unrelated account and records the optional filesystem features.
Each device case uses a loop with a separate 512 MiB backing file. Provide `makefs-freebsd`, dm-crypt, FUSE, and the verified, corrected UFS2 driver. The device cases check the original UFS2 filesystem, stop the driver with normal close, and release the loop. They give coverage for the owned block device path. For a physical sample, use its assigned physical device case.
Use `--suite linux-tagged-mount` on a Linux host for the original eight cases plus L06.
L06 opens two disposable LUKS2 files with separate tags. It closes the selected file by source and tag, reads the control file through its original mount, then closes the control.
Provide native loop and dm-crypt support, `cryptsetup`, `losetup`, writable ext4 support, and passwordless sudo for the login user.
Use `--suite linux-wayland` for L07. The script starts a private Sway compositor with software rendering. It identifies the installed Lurker window, verifies a shared-memory buffer, sends one Tab press and release, and verifies that the window receives both. It checks the normal Wayland close, application exit, and display release.
Provide `sway`, `swaymsg`, and `wtype` on the selected Linux host.
Use `--suite distribution` on one of the six Linux hosts for the original eight cases plus its assigned filesystem case D01–D06.
The case uses the installed native package and checks the selected UFS driver before the workload. See the [Linux distribution cases](platforms/LINUX.md).
On all six Linux hosts, this selection also runs V01 on LUKS1, LUKS2, and VeraCrypt with native UFS1. V02 uses plain UFS1 backing for gocryptfs, CryFS, and Cryptomator. The suite checks the loaded UFS module, both accounts, and optional filesystem features. Provide the UFS module for the running kernel and `makefs-freebsd`. When the verified build configuration disables UFS write support, the suite blocks the writable cases before they create a vault. The test records unknown build configuration separately and checks writable access on the owned fixture.
Use `--suite implemented` to combine the file, frontend, and storage cases with all five Linux L08 cases.
The fresh build selection plans 35 cases per Linux host, 31 on NetBSD, 30 on each other BSD host, and 29 on macOS. Each total includes B01–B06.
For a fresh pilot, build and install once per target. If you supply a candidate manifest, use the original package and run zero build cases. Run each selected case once. Restore any package changes after the final case.
All selections use the same scripted worker, collection, cleanup, and report procedure.
The command waits for the report. It requires no model service or AI agent.
On the physical Mac, the recipes permit happy paths only. E10 and E11 remain planned and blocked by that policy.
The Mac S08 recipe omits the second keyfile create that must fail on a VM.
These selections do not complete filesystem, device, desktop, recovery, or native platform qualification.

To run the implemented selection on all eleven hosts, start one command:

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit HEAD --host all --suite implemented
```

The planner freezes the selected keys, host profiles, storage inputs and packaging inputs before SSH.
The coordinator observes all host identities before dispatch. It uses `parallel_hosts` from the site file.
Each worker executes only its host's planned keys and selects its native packaging inputs.
The command waits for one round report with eleven individual host reports.
An unavailable host remains in the report. An unrelated host failure does not cancel the other hosts.
Check Python before dispatch. The worker checks Git, tools, permissions and selected capabilities under the host lock.
Record each unmet requirement. Keep the planned keys visible. Block dependent work and continue independent work where safe.
The report remains a development report. The complete qualification catalog is still required for `run`.

Read `qualification_round` and `qualification_report` from the console output.
The exit codes are 0 for PASS, 1 for FAIL, 2 for INCOMPLETE, and 64 for invalid input.
Use the recorded round ID with `lurker-test collect` after a coordinator interruption.
Use `lurker-test report --round ROUND_ID --output-root OUTPUT_ROOT/pilots` to reproduce a development report offline.

Use a UTC timestamp and a random 128-bit suffix for the round ID.
Generate the suffix once. Reuse the recorded ID for collect and report.
Keep the planned checkout across an SSH interruption. A new build gets a new round ID.

### Recover an unstarted Mac build

Collect the original terminal evidence before recovery. Use the current site file and original round ID.
This command applies to a B04 failure caused by a nonprivate Cargo target directory before any native build child starts.

```sh
lurker-test recover --config site.toml --round ROUND_ID --host macos
```

The command verifies the original dispatch, boot, lock owner, and collected report bundle.
It requires an empty build-command record and dependency blocks for installation and installed tests.
It checks for original processes, open files, package resources, attached images, and mounts.
The command keeps the lock if a check fails. If all checks pass, it releases the original lock and saves a recovery record in the private round directory.
The original report keeps its original failed verdict. Use a new round to build again.

## Plan and dispatch

Use this sequence after the [migration](IMPLEMENTATION_PLAN.md#migration-order).
It replaces the checkout sequence for all QA selections.

1. Identify the suite revision. Verify and freeze each selected package and digest.
2. Freeze the inventory, recipes, fixtures and expected case list.
3. Write the round manifest locally before the first SSH connection.
4. Check the assigned identity and worker interpreter. Acquire the host lock.
5. Check the current tools, permissions and capacity needed for testing and installation.
6. Transfer the assigned package, suite and test inputs. Verify each digest.
7. Save the observations. Do not install, upgrade or repair prerequisites.
8. Verify the existing installation or install the supplied package. Keep the same package for recovery and lifecycle tests.

Probe native identities in a read-only first pass. Check for duplicate identities before installation on the reachable hosts.
Check each late identity against the saved inventory before dispatch. Preserve any earlier terminal evidence.
If a required tool is missing, record it and block the affected work. Leave prerequisite installation to the administrator.
After a reboot, verify the assigned machine, new boot and required capabilities before starting new work.
Never access a product checkout or fetch a product revision during a QA round.
Use an exclusive host lock across accounts, aliases, reboots, and dispatcher restarts.
Bind the lock to the round, host identity, worker instance, and boot identity.
A live or uncertain owner blocks a new job.

## Host sequence

| Phase | Required result |
| --- | --- |
| Preflight | Record OS, release, architecture, boot ID, UID, tools, mounts, devices, packages, and current sessions. Verify the host profile. |
| Capacity | Measure the paths used by the selected stages. Record RAM and swap. Reserve the recipe peak plus its minimum free space on each affected filesystem. |
| Installation | Verify the selected package and installed files. Preserve the initial package state for restoration. |
| Test | Run the planned QA cases in dependency order. Run one storage case at a time on each host. |
| Cleanup | Close owned sessions normally. Compare the final inventory with preflight. Retain identified failed fixtures and any uncertain lease. |
| Collect | Publish host evidence on the host. Copy it to the coordinator. Verify every listed file before report publication. |

Use the same verified package for B06. Restore any installation changes after safe cleanup.
Keep results on a filesystem outside the mounted test fixture.
Monitor free space during the job. Stop new allocations at the recipe limit.

### Linux vault reboot in a round

The `linux-reboot` selection runs V10 on LUKS2, LUKS1, and VeraCrypt files with a Btrfs filesystem. It also runs V10 on CryFS, Cryptomator, and gocryptfs directory vaults on a plain Btrfs image. In the site file, set `reboot_guest = true` for the disposable Linux guest. The guest must have a normal shutdown command and must accept SSH connections again after it starts.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host debian --candidate-manifest CANDIDATES_JSON --suite linux-reboot --case V10
```

The worker installs the saved native package once. For each case, it writes and closes a new vault. Then it opens that vault, appends data, and requests a normal reboot with the vault open. It verifies the new boot of the same kernel and checks that the old storage resources are gone. For a directory vault, it mounts the original backing image and checks its Btrfs UUIDs and ciphertext directory. It opens the original vault and compares all five hashes. The worker closes the vault and removes the fixture before the next case. It restores the initial package state at the end of the round. The round runs zero Lurker builds.

To run one format, give its full case key. For example, use `--case debian/V10/luks1/btrfs/inner/file/mixed/cli/passphrase/aes/default` for LUKS1 on Debian.

If the coordinator stops after the reboot request, use `lurker-test collect --config site.toml --round ROUND_ID` with the current site file. Collection uses the original request. If readback started and its result is uncertain, preserve the lock and fixture for reconciliation.

Collect the original pilot with its saved reboot request. A new pilot checks the current boot and its prerequisites directly.

### NetBSD vault reboot in a round

The `netbsd-reboot` selection runs V10 on a CGD file with FFSv2 and a CryFS directory on a plain FFSv2 image. To run one case, give its full case key with `--case`.

In the site file, set `hosts.netbsd.reboot_guest = true` for the assigned disposable NetBSD guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host netbsd --candidate-manifest CANDIDATES_JSON --suite netbsd-reboot --case V10
```

The script installs the saved package once. For each case, it writes and closes a new vault, opens it again, and appends data. It requests a normal reboot with the vault open. On the new boot, it checks the installed package and the release of the old mount and devices. For CGD it checks the original image and sidecar. For CryFS it mounts the original FFSv2 image and checks the original ciphertext directory. It opens the same vault, compares all five file hashes, closes the vault, and removes the fixture. After the last case, it restores the initial package state. The round runs zero Lurker builds.

For N06, verify the existing [NetBSD ZFS shutdown hook](../ENVIRONMENT_SETUP/native/netbsd/README.md#zfs-shutdown-hook-for-n06). Use the same command with `--case N06`. This case uses one CGD file with a ZFS data slice. After the append, the test records the original pool GUID and requests a normal reboot with the vault open. During shutdown the hook exports that pool. After reboot the test checks the export record and the original CGD recovery file. It requires the original pool GUID, a normal import in the ZFS history, and all five file hashes. A forced import fails the case.

If the coordinator stops after the reboot request, wait for SSH on the guest. Use the current site file and original round ID with `lurker-test collect`. Keep the original lock and fixture if the readback result is uncertain. A new pilot checks the current host and boot directly.

### OpenBSD CRYPTO reboot in a round

Set `hosts.openbsd.reboot_guest = true` for the assigned disposable OpenBSD guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host openbsd --candidate-manifest CANDIDATES_JSON --suite openbsd-reboot \
  --case openbsd/V10/softraid/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

This selection uses a saved TGZ and one CRYPTO file with FFSv2. The test writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the new boot it checks the installed package and the release of the original CRYPTO disk, vnode, and mount. It opens the same vault, checks the original FFSv2 identity and all five hashes, then closes and retires the fixture. At the end, the script restores the initial package state. The round runs zero Lurker builds.

If the coordinator stops after the reboot request, wait for SSH on the guest. Collect the same round with the current site file. A new pilot checks the current host and boot directly.

### OpenBSD RAID1C reboot in a round

Set `hosts.openbsd.reboot_guest = true` for the assigned disposable OpenBSD guest. Use a verified TGZ with the guest's matching runtime inventory. Reserve space for two 512 MiB files in the case work directory.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host openbsd --candidate-manifest CANDIDATES_JSON --suite openbsd-reboot \
  --case openbsd/V10/raid1c/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

The worker verifies the two file identities, mirror slots, array UUID and descriptor. It writes the payload, closes the array, then opens it with Auto and appends data. It leaves the mirror open for a normal reboot.

On the confirmed new boot, the worker checks the installed CLI and verifies that the old mount, session, softraid disk and both vnodes are gone. It checks both original files and the descriptor before using Auto again. Both members must be online. The worker verifies the original FFSv2 identity and five payload hashes, closes the mirror and checks resource release before retiring the fixture.

If the coordinator stops after requesting the reboot, use `lurker-test collect` with the original round ID and site file.

### OpenBSD CryFS reboot in a round

Set `hosts.openbsd.reboot_guest = true` for the assigned disposable OpenBSD guest. Use a saved TGZ with a runtime inventory that matches this guest.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host openbsd --candidate-manifest CANDIDATES_JSON --suite openbsd-reboot \
  --case openbsd/V10/cryfs/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default
```

The script creates a CryFS vault on a plain FFSv2 image. It writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the confirmed new boot, it verifies release of the old plaintext mount, session, and vnode. It attaches the original image and checks the original FFSv2 identity before it mounts the backing. It opens the original CryFS vault, verifies all five hashes, closes the vault, and retires the fixture. The script restores the initial package state. It runs zero Lurker builds.

To run CRYPTO and CryFS in the same package installation, give both case keys. Each case runs one reboot with its own fixture. Use `lurker-test collect` with the current site file and original round ID after a coordinator interruption.

### DragonFly BSD LUKS1 reboot in a round

Set `hosts.dragonflybsd.reboot_guest = true` for the assigned disposable DragonFly guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host dragonflybsd --candidate-manifest CANDIDATES_JSON --suite dragonfly-reboot \
  --case dragonflybsd/V10/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default
```

This selection uses a saved PKG and one LUKS1 file with UFS1. The test writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the new boot the recovery script loads the stock DragonFly device mapper modules if they are absent. It checks the installed package and the release of the original mappings and vnodes. It opens the original vault, verifies five file hashes, and closes and retires the fixture. At the end, the script restores the initial package state. The round runs zero Lurker builds.

If the coordinator stops after the reboot request, wait for SSH on the guest. Collect the same round with the current site file. A new pilot checks the current host and boot directly.

### FreeBSD GELI reboot in a round

Use the saved package to run F06 on GELI and XFS and V10 on GELI and UFS2.
Set `hosts.freebsd.reboot_guest = true` for the assigned disposable guest.
Have the guest administrator enable the FreeBSD shutdown service for one private test mountpoint under `/var/db/lurker-lab/freebsd-shutdown-fixture/`.
The service plan must list that mountpoint for the `root` account.
Before the run, create the mountpoint with mode `0700` and give ownership to the SSH login account.
Keep the parent directory under root ownership with write access for root only.
Use an empty mountpoint and a parent without an existing `vault.img` file.
Give the service a shutdown watchdog greater than 45 seconds. The case reserves 45 seconds for other shutdown services.

```sh
lurker-test pilot --config site.toml --repo ./lurker --commit PRODUCT_COMMIT \
  --host freebsd --candidate-manifest CANDIDATES_JSON --suite freebsd-reboot --case F06 \
  --case freebsd/V10/geli/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

The worker runs both cases in order with the same installation. It uses a fresh image for each case and retires it before the next case uses the mountpoint. It saves a separate checkpoint for each reboot under the original host lock. It verifies the new boot of the same kernel and the installed CLI before readback. Each case checks five hashes in its original vault and verifies the installed package. The worker restores the initial package state after the last case. The report records one result per case and the original and new boots.

If collection stops after a reboot request, use `lurker-test collect --config site.toml --round ROUND_ID`. The coordinator observes that request and uses the checkpoint for its case. Completed cases keep their original results. The round runs zero Lurker builds. If readback started and its completion is uncertain, preserve the original lock and fixture for reconciliation.

### BSD VeraCrypt file reboot

Use the saved package and an assigned disposable guest with `reboot_guest = true`. Use a guest that keeps `/var/tmp` across a normal reboot and starts SSH again. Select one of these keys.

| Host | Selection | Full case key |
| --- | --- | --- |
| FreeBSD | `--suite freebsd-reboot` | `freebsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default` |
| OpenBSD | `--suite openbsd-reboot` | `openbsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default` |
| DragonFly BSD | `--suite dragonfly-reboot` | `dragonflybsd/V10/veracrypt/hammer2/inner/file/mixed/cli/passphrase/aes/default` |

Pass the full key with `--case`. The test creates a private VeraCrypt file, writes and closes it, then opens it again and appends data. It keeps the append mount open when it requests the reboot. On the new boot, the test verifies the installed package, the original image, and release of the old mount, native providers, and session. It opens the same vault, verifies the native filesystem identity and all five file hashes, and closes and retires the fixture. The worker restores the initial package state. The pilot runs zero Lurker builds.

After an interruption, use `lurker-test collect` with the current site file and original round ID. Keep the original report and any fixture with uncertain ownership.

### FreeBSD and DragonFly directory vault reboot

Set `reboot_guest = true` for the assigned FreeBSD or DragonFly BSD guest. Select each directory route by its full V10 key. On FreeBSD, use `--suite freebsd-reboot` and replace `ENGINE` in `freebsd/V10/ENGINE/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default` with `cryfs`, `cryptomator`, `gocryptfs`, or `pefs`. On DragonFly BSD, use `--suite dragonfly-reboot` and replace `ENGINE` in `dragonflybsd/V10/ENGINE/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default` with `cryfs`, `cryptomator`, or `gocryptfs`.

The test writes the payload to a directory vault on a plain filesystem image. After a normal reboot, the test verifies release of the old mounts and devices. It remounts the original image, checks the original UFS2 or HAMMER2 identity, opens the original vault, and compares the five hashes. The tests share one saved package installation. Use the current site file and original round ID to collect after an interruption.

For the [DragonFly Y07 combined reboot](platforms/DRAGONFLYBSD.md#y07-combined-directory-reboot), select `--suite dragonfly-reboot --case Y07` with a saved candidate. This case requires reboot authority and formats the assigned plain HAMMER2 partition. All three directory engines stay open through one reboot.

### Standalone FreeBSD reboot

Use `lurker-test freebsd-shutdown --case V10` for the standalone GELI and UFS2 reboot pilot. Set `hosts.freebsd.reboot_guest = true` for the assigned disposable guest. Supply the private mountpoint, the exact product commit and installed CLI digest, and the seconds necessary for other shutdown services. The guest administrator must enable the installed FreeBSD shutdown service for that mountpoint. The pilot checks that the configured service can close the vault. It starts a normal reboot with the vault open, verifies the new boot, and compares all five hashes after reopen. The existing F06 selection uses GELI and XFS.

If the coordinator exits after it requests the reboot, keep the original operation directory and use the current site file. Read the operation ID from the directory printed by the command.

```sh
lurker-test freebsd-shutdown --config site.toml --resume OPERATION_ID
```

Resume verifies the saved reboot request, guest, kernel, and host lock. It uses the original installed CLI digest and committed payload to finish the readback. It sends no second reboot request and creates no new vault. If readback already started and has no verified completion record, retain the original fixture and logs for reconciliation. If readback completed, resume can finish releasing the lock and return the saved result.

During full qualification, the plan and the worker use the saved `reboot_guest` assignment for each host. If the value is absent or false, the V10 cases for that guest report a site policy block before the worker opens a vault. F06, N06, and Y07 use the same rule. An assigned guest requires the native case for that platform.

Configure the guest to mount the work and results filesystems at their assigned paths before it accepts SSH after reboot. If a mount is missing, restore the original filesystem at its assigned path. Use `lurker-test collect` with the current site file and original round ID to continue from the saved checkpoint.

## Recovery after site changes

Use a valid current site file. Its output root must point to the archive
for the original round or operation. Collection does not require the site
file to have the same digest as at launch. For example, changing the Fedora
SSH alias does not prevent collection of a Debian result.

Keep the verified plan, assignments, paths, requests and evidence from the
original round. Use the current SSH alias to reconnect. Verify the recorded
machine and account before continuing. A changed alias cannot start work on
a host whose identity the coordinator has never recorded for this round.
Retain the lock and boot checks. A reboot still requires permission in both
the original assignment and the current site file.

For standalone FreeBSD shutdown recovery, keep the operation directory
and use the work root recorded in its manifest. Older manifests omit
this path. For those operations, supply the original FreeBSD work root
in the current site file.

## Failure and interruption

Give every recipe an argv list, expected exit, assertions, deadline, log destination, and dependency list.
Use a fixed locale and UTC. Keep the real OS clock and secure random generator for product operations.
Never put generated secrets in argv, logs, or the report.
Use private pipes or the tested terminal prompt for credentials.

Commit the job identity on the host before launch. Use one launch token per host and round.
On reconnect, read the persisted token and worker state before any dispatch decision.
Follow the [adaptive polling plan](IMPLEMENTATION_PLAN.md#adaptive-ssh-polling). Keep the last observed case state while SSH is unavailable.
The planned automatic retries and [six case statuses](REPORT.md#classify-each-planned-key) require a runner update.
For an older runner that exits after an interruption, use `collect` with the same round ID.
Collect terminal receipts without rerunning tests. Preserve the first failed observation.
Use a new round ID for a new test attempt.

For a timeout during storage I/O, stop observation at the deadline.
Keep the lock, process identity, fixture, and native resource state.
Do not force an unmount, detach a provider, or reboot to obtain a terminal result.
Stop dependent cases. Continue work on independent hosts.
At the fixed collection deadline, publish all planned hosts. Preserve each verified outcome and each known prerequisite block.
Under the new contract, mark each unresolved selected key ERROR and identify the cause. A temporary disconnect alone does not change the result.
A later collection can publish a new report revision from the same round.
