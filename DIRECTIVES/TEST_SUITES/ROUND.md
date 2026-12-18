# Round procedure

Use the [coordinator requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements).
The [approved interface](SCOPE.md#independent-tools) is
`lurker-test all --build BUILD_ID`.
It uses [published native packages](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs).
For another run, repeat the command. For interrupted collection, use the original round ID.

Start with [prepared hosts](SCOPE.md). In this guide, `TEST_ROOT` means the test directory,
`/srv/build/lurker/test` with the [default layout](../ENVIRONMENT_SETUP/INVENTORY.md#directory-layout).
Replace `BUILD_ID` with the operation ID printed by Build.
The runner checks the assigned hosts directly. It never installs missing prerequisites or requires a previous installer run.

## Package console

Run from the repository root with all eleven assignments in `tools/conf/site.toml`. Select the
[published release](../BUILD_AND_PACKAGING/packaging/package-interface.md) by ID.
Use the same ID for repeated tests of that release.
Set [host permissions](SCOPE.md#host-permissions) per host.
Normal reboot procedures require `allow_reboot = true` on the assigned disposable guest.
Each new test run creates a new round ID. Record this ID before you close the console.

```sh
lurker-test all --build BUILD_ID
lurker-test collect --round ROUND_ID
lurker-test report --round ROUND_ID --output-root TEST_ROOT/rounds
```

Use `collect` after a coordinator interruption. Use `report` for offline replay.
For a pilot, set the report root to `TEST_ROOT/pilots`.
Use the
[Build command](../BUILD_AND_PACKAGING/BUILD.md#outcome)
to produce a new package. QA does not run B01–B04, R05 or Y03.

Use one installed QA wheel for different package revisions. See the
[desktop checks](DESKTOP_WINDOW.md#renderer-declaration).

## Automatic cleanup

A round saves the Build ID and per-host package metadata. It does not store installers.
The coordinator marks the release in use until it verifies the collected results and
clean resource state. Interrupted work keeps its release available for recovery.
After verified transfer, remove disposable uploads and transfer copies. Use the
verified host results for offline replay, including after the release expires.

Keep the newest `keep_test_rounds` completed full rounds by creation time and ID.
Count a round once across report revisions. Include completed product failures.
Exclude pilots and campaigns. Defer cleanup for pending work, retained resources
and the configured baseline. Remove the expired worker results, transfers and
round directories before the coordinator archive. Refresh the combined report
from the remaining rounds. Retry deferred cleanup on the next full collection.

## Run the native acceptance sequence

For release qualification, use the [acceptance script](../../tools/qa/tests/run_native_acceptance.py)
from the same revision as the installed suite. Copy the script outside the
checkout. Use the Python interpreter from the installed suite environment.
Use an empty test directory for this acceptance script. Keep the site package roots unchanged.

```sh
python -I run_native_acceptance.py --config /path/to/checkout/tools/conf/site.toml --build BUILD_ID </dev/null
```

The script verifies the Build manifest offline. It runs `lurker-test all`
once with the selected Build ID. The script checks the digests, audits the
recorded commands and replays the reports without running another case.
It compares the full HTML report byte for byte.

Read `TEST_ROOT/acceptance/result.json` for the verdict, audit and report
digest. Use the original round ID to resume an interrupted collection.
Run fault campaigns separately on assigned resources.

## Compare three complete rounds

This comparison is optional. A single full round is sufficient for native
acceptance. Offline replay checks report reproducibility. It cannot establish
repeatability of product behavior across runs.

Run the same `all` command three times. Keep the same hosts, packages, test
code and fixtures. Supply the three round directories in time order.

```sh
lurker-test compare TEST_ROOT/rounds/ID_1 TEST_ROOT/rounds/ID_2 TEST_ROOT/rounds/ID_3 > comparison.json
```

The command replays the reports offline. It compares each later round with
the first. Read `incomparable` for changed or unverified inputs. Read
`differences` for changes in cleanup, outcomes and the first assertion that
differs. The comparison keeps each round verdict. Exit 1 means a round
failed. Exit 2 means the comparison found a difference, an incomplete round
or inputs that it could not compare. Exit 0 requires three matching PASS
rounds. A repeated failure remains a failure.

For each host, read the three `command_audit` entries in round order.
Each entry counts assertion steps with command arguments and cases without
a receipt. It lists direct calls to source, build, package creation or Setup
tools by case and step. A missing receipt or a listed command prevents a
successful comparison. The audit uses recorded arguments, including simple
sudo calls. It cannot see unrecorded child processes or shell script bodies.
Use it with the verified package inventory and the frozen QA catalog.

## Read the all-host report

After collection, open `TEST_ROOT/full-report/index.html`. The coordinator prints the path as `full_report`. The page includes each registered case, even if the run selected only one host. See the [count and selection rules](REPORT.md#all-host-report).

In the private site report, expand **History and evidence** on a case.
Select **Full log** for the step you need. Keep the page beside the
`rounds` and `pilots` directories. The links use the original private
files. The publisher verifies the size and SHA-256 of each linked file.
A damaged log stops the refresh and leaves the previous page in place.

Use `--destination` to make a portable page without private log links.
Keep the source directories private. Do not serve the site output root.

Use the following commands to make an empty page, refresh the site report, combine sites, or show a selection. Use the site output root that contains `pilots` and `rounds`. Give each export its own private destination directory. The tool creates the directory if needed and replaces only its report page.

```sh
lurker-test full-report --destination ./empty-report
lurker-test full-report --output-root TEST_ROOT
lurker-test full-report --output-root SITE_A --output-root SITE_B --destination ./combined
lurker-test full-report --output-root TEST_ROOT --round ROUND_ID --destination ./selected
```

Repeat `--round` to select more runs. This selection excludes standalone records because they have no round ID. Without a selection, the tool reads [campaign and control results](REPORT.md#separate-campaigns-and-controls) from each site.

The command runs offline. It needs no SSH configuration, source checkout or Lurker build. Exit 0 means the page was written. Use the original round report for the test verdict. Keep the input archives private. Review the report before you share it.

## Test an existing candidate

Select one host or use `--host all`. Repeat `--suite` to combine named suites.
Use `--suite all` alone for the complete product selection.
Repeat `--case` to select IDs or exact keys. The planner adds required cases.
If the selection includes B05, the planner also includes B06. B06 runs
last to test the package cycle and restore the initial state when safe.
A matching pre-existing installation stays in place.
A missing package blocks dependent work. The worker cannot use an unrelated local installation.

```sh
lurker-test pilot --build BUILD_ID --host debian --suite file --suite storage
lurker-test pilot --build BUILD_ID --host debian --suite storage --case S03
```

Use one release throughout a pilot. Restore package changes after the last case.
Use a fresh fixture for each independent case. R03 can run in a regression
selection on supported hosts. Keep full storage, injected I/O errors and
power loss in [separate campaigns](CAMPAIGNS.md). After a restart, verify
the installed release before data recovery. Keep the lock if cleanup is uncertain.

For a retry, start a new pilot with the same packages.
After an unexpected restart on the same kernel, use `collect` to retrieve a
terminal receipt from the original job. A restart without a terminal receipt
does not authorize a new worker. For a planned FreeBSD reboot, use the
[saved checkpoint procedure](#freebsd-geli-reboot-in-a-round).

### Export the candidate manifest

Use this command only for historical build archives.
New QA rounds select the published release by ID.

```sh
lurker-test candidates --output-root TEST_ROOT/pilots --round PRODUCING_ROUND
```

## Development runs

```sh
lurker-test pilot --build BUILD_ID --host debian --suite storage
```

The default `smoke` selection has four cases per target. B05 checks installation,
S01 and E01 exercise the installed product, and B06 checks the package cycle.
The `file` selection has 19 cases per host. The `frontend` selection has nine.
The plan excludes cases disabled by host permissions. A missing runtime prerequisite blocks the affected selected case.
S05 checks the installed window, native response and normal close.
Require a reply from the original X11 window on Linux and BSD. On the Mac, check the original window and its focus through Accessibility.

```sh
lurker-test pilot --build BUILD_ID \
  --host macos --suite macos-startup --case S05
```

The Mac startup case uses the saved DMG and runs zero Lurker builds. See the [native window procedure](DESKTOP_WINDOW.md#macos-window-lifecycle) for the login, approval, focus and cleanup checks.
S02 checks the installed helper protocol. S08 checks keyfile and passphrase generation through private capture.
Linux and BSD S07 verify unequal field contents before and after the Create click. Require normal cancellation and no helper execution.
On macOS, use [native desktop input](DESKTOP_INPUT.md) to verify the same S07 refusal. See [the mismatch contract](DESKTOP_CREATE_MISMATCH.md).
Linux and BSD S06 check the installed desktop storage lifecycle, mounted payloads, helper executions, and native release.
Use `--suite regression` for R06 on those hosts. R06 prepares the vault with the CLI, appends data through the desktop, and verifies that data through the CLI.
See [the desktop storage contract](DESKTOP_STORAGE.md) and [the regression profile](REGRESSION.md).
Use `--suite storage` on any assigned host for the four smoke cases plus S03 and S04.
S03 runs the installed CLI create, write, close, append, reopen, and verify sequence.
S04 runs the same sequence through private installed-helper JSON requests.
On macOS, both cases use an encrypted Apple disk image with APFS. They use normal open and close operations on the assigned private files.
Both cases require a verified installation and all four frozen storage inputs. B05 checks the supplied package and installation. An unavailable input blocks its dependent cases before fixture preparation.
On NetBSD this selection also includes N01. It verifies refusal with the sidecar absent, restores the original sidecar, and checks the reopened file hashes.
Use `--suite bsd-file-storage` for V01 on the default FreeBSD, NetBSD, OpenBSD, or DragonFly file vault. The script verifies the namespace actions and final hashes, checks access for the login user and an unrelated account, and records the optional filesystem features before the final close.
On FreeBSD, use this selection for separate GELI and VeraCrypt files with UFS1, UFS2, ext4, HAMMER2, ZFS, exFAT, NTFS, XFS, or Btrfs. The test checks the original encryption provider and native filesystem identity on every open. The [ZFS cases](platforms/FREEBSD.md#v01-zfs-file-vaults) also check pool export after each close. The [XFS and Btrfs cases](platforms/FREEBSD.md#v01-xfs-and-btrfs-file-vaults) check release through the live guardian.
Use `--suite freebsd-device-storage` for all 36 FreeBSD V01 cases in one package cycle. It runs GELI and VeraCrypt on separate files and GPT partitions. It covers UFS1, UFS2, ext4, HAMMER2, exFAT, NTFS, ZFS, XFS, and Btrfs. Without an assignment, use one private file-backed disk on the local CTL CAM SIM. This also applies to F02 device cases. Block the device case if the local port cannot be isolated or an explicit assignment is invalid. See the [FreeBSD partition procedures](platforms/FREEBSD.md#v01-xfs-and-btrfs-partitions).
On NetBSD, this selection uses separate CGD files for FFSv1, FFSv2, NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS. On each open it checks the native mount and expected filesystem identity. It also checks the ext4, exFAT, and ZFS filesystem sizes against the original CGD slice before test writes. Use `--suite netbsd-wedge` for N02, V01 with these eight filesystems on an assigned wedge, and V01 with NTFS, FAT32, HAMMER2, ext4, exFAT, and ZFS files in one package cycle. Each case retires its fixture before the next case starts. The `netbsd` selection also includes the wedge cases.
On OpenBSD, this selection uses separate CRYPTO and VeraCrypt files and separate RAID1C file pairs for FFSv1 and FFSv2. It verifies the original vnodes and filesystem identity on every open. RAID1C also checks the original pair and its descriptor.
On DragonFly BSD, this selection includes V01 LUKS1 on UFS1, HAMMER2, ext4, exFAT, and NTFS, V01 VeraCrypt on HAMMER2, UFS1, FAT32, ext4, exFAT, and NTFS, both Y01 file lifecycles, the Y02 HAMMER2 file, and the Y08 FAT32 exchange case. Y08 verifies geometry, caller ownership, and the fixed file after reopen.
Use `--suite bsd-directory-storage` for V02 on plain backing. FreeBSD uses UFS1, UFS2, ext4, HAMMER2, and ZFS with CryFS, gocryptfs, Cryptomator, and PEFS. FreeBSD also uses exFAT and NTFS with CryFS, gocryptfs, and Cryptomator. DragonFly uses HAMMER2, UFS1, exFAT, ext4, and NTFS with those three engines. NetBSD uses FFSv1, FFSv2, ext4, NTFS, HAMMER2, and ZFS with CryFS. OpenBSD uses FFSv1, FFSv2, and NTFS with CryFS. The same fixed payload and namespace checks run inside the directory vault. The script checks both accounts, records the optional filesystem features, and releases the vault and the backing image.
Use `--suite dragonfly-platform` to run both Y01 file lifecycles, the Y02 HAMMER2 file, the five Y04 gocryptfs backing cases, the Y05 replacement controls, the nine Y06 helper and process-loss cases, the Y08 exchange case, and all three DragonFly R03 CLI cases in one native package cycle. The Y02 file case checks namespace changes and sync, then compares the original DATA filesystem and cluster UUID on each open. Use `--suite dragonfly-device` for file and partition coverage. Only the encrypted device routes require a [disposable assigned ATA partition](platforms/DRAGONFLYBSD.md#assigned-data-partition). Each V01 and Y02 partition case requires its matching file case to pass first. V01 runs LUKS1 and VeraCrypt on UFS1, HAMMER2, ext4, exFAT, and NTFS. Y02 uses VeraCrypt with HAMMER2. V02 runs fifteen image cases and three plain HAMMER2 partition cases. For V02 without an assignment, create a private 1026 MiB GPT vnode disk. An invalid assignment blocks the affected operation. Never substitute another disk.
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
For V04 through V08 on macOS, use private vaults and verify each refusal and the original data under the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac).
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
Use `--suite macos-storage` for V01 file and virtual GPT cases and V02 plain backing images. See the [Mac file routes](platforms/MACOS.md#v01-file-storage-pilot), [partition prerequisites](platforms/MACOS.md#v01-virtual-gpt-partitions) and [directory cases](platforms/MACOS.md#v02-directory-storage-pilot).
Use `--suite linux-create-refusal` for the Linux V07 file and directory cases. It checks LUKS1, LUKS2, both VeraCrypt privilege modes, CryFS, gocryptfs, and Cryptomator.
The cases verify that create preserves the existing destination and leaves no live lease or session.
Use `--suite policy` on a Linux host for the four smoke cases plus four L08 file refusals and one device refusal.
Require the installed host filesystem helper before the file requests. A missing helper cannot prove their filesystem policy.
The device policy runs before helper discovery and has no filesystem-helper prerequisite.
The device request uses `--force` on a fresh owned loop. It gives no physical-device qualification credit.
Use `--suite regression` on Linux or BSD for the four smoke cases and the available regression cases for the host.
R01 uses the installed CLI and the default native file backend. It commits one SQLite row, closes and reopens the vault, then commits a second row. After the final reopen, it checks both rows in order and verifies database integrity. The selected host Python must provide `sqlite3`.
On macOS, use `--suite macos-preferences` to run R01 on the default encrypted Apple image. This selection also runs the Mac R02, R07, and R08 cases.
On Linux, R06 uses the CLI to create, write to, and close a default vault. The installed desktop opens that vault, appends through the mount, and closes it normally. The CLI reopens the same vault and verifies the payload. R06 requires the same X11 tools and pinned inputs as S06.
Use `--suite linux-keyslots` on a Linux host for the four smoke cases plus four L01 cases.
The two header cases use a private regular file, confirm slot changes and refusals, and authenticate each surviving slot with cryptsetup.
The two mounted cases use ext4 inside LUKS1 and LUKS2 files. Reopen the same payload with each key before removing the original key. Check that the removed key fails and the remaining key opens the original payload.
Use `--suite linux-cross-mode` on a Linux host for the four smoke cases plus L02.
The L02 Btrfs cases cover three ciphers and both credential classes.
The baseline across the six Linux hosts has 144 same-mode creation cases
and 72 VeraCrypt interchange cases. A further 12 cases require login-user
LUKS create, open and mount refusals. Each independently qualified new
LUKS version adds six same-mode profiles per host plus both directions
of interchange. With both versions on all hosts, require 216 same-mode
profiles. The expected matrix is independent of client discovery.
Count creation, interchange, refusal and race results separately.

The independent `tools/qa/cases/test-linux-luks-sectors.py` control
compares reads, partial writes and durability against a stock dm-crypt
mapping before filesystem tests. Use one fresh private scratch directory
per geometry, cipher and version on an assigned disposable guest. Verify
the installed provider digest separately. Run the worker as the login
user. Administrator operations in this comparison are restricted to the
stock reference. A missing prerequisite or reduced profile earns no
interoperability credit.

The L02 race uses a fresh VeraCrypt file with ext4. It writes through the login-user mode, reads after a separate reopen in each mode, and requires one owner when both modes try to open the file together.
Provide the installed VeraCrypt tools, `cryptsetup`, `losetup`, writable ext4 support, and the verified Linux filesystem helper.
The running kernel must support FUSE and dm-crypt. The login user needs access to `/dev/fuse` and passwordless sudo for the native loop inspection and privileged mode.
Use `--suite linux-force` on a Linux host for the four smoke cases plus the two L03 credential cases. The script creates and replaces a private closed LUKS2 file. It verifies that the old file bytes stay the same and that the new file enters the directory in one rename after the write. It opens the new vault, writes fixed data, and tries the force command while the vault is open. The command must refuse it and preserve the mounted data. The script closes and removes the test fixture.
Use `--suite linux-ufs2-namespace` on a Linux host for the eight base cases, L05 with LUKS2 and the three directory engines, and V01 with LUKS1, LUKS2, and kernel-backed VeraCrypt on separate files and devices.
For each directory case, format a private UFS2 image. Bind the native FUSE process and superblock to that image. Verify each namespace action and all five final digests. Close the vault and release the original UFS2 image and driver.
The file cases use the installed CLI and the corrected UFS2 driver. They check namespace changes, five hashes after the last reopen, and driver exit after normal close. V01 also verifies access for the owner and an unrelated account and records the optional filesystem features.
Each device case uses a loop with a separate 512 MiB backing file. Provide `makefs-freebsd`, dm-crypt, FUSE, and the verified, corrected UFS2 driver. The device cases check the original UFS2 filesystem, stop the driver with normal close, and release the loop. They give coverage for the owned block device path. For a physical sample, use its assigned physical device case.
Use `--suite linux-tagged-mount` on a Linux host for the four smoke cases plus L06.
L06 opens two disposable LUKS2 files with separate tags. It closes the selected file by source and tag, reads the control file through its original mount, then closes the control.
Provide native loop and dm-crypt support, `cryptsetup`, `losetup`, writable ext4 support, and passwordless sudo for the login user.
Use `--suite linux-wayland` for L07. The script starts a private Sway compositor with software rendering. It verifies a shared-memory buffer commit on the installed Lurker window. It sends one Tab press and release and verifies that the window receives both. It checks normal close on the same toplevel, application exit, and display release.
Provide `sway`, `swaymsg`, and `wtype` on the selected Linux host.
Use `--suite distribution` on one of the six Linux hosts for the four smoke cases plus its assigned filesystem case D01–D06.
The case uses the installed native package and checks the selected UFS driver before the workload. See the [Linux distribution cases](platforms/LINUX.md).
On all six Linux hosts, this selection also runs V01 on LUKS1, LUKS2, and VeraCrypt with native UFS1. V02 uses plain UFS1 backing for gocryptfs, CryFS, and Cryptomator. The suite checks the loaded UFS module, both accounts, and optional filesystem features. Provide the UFS module for the running kernel and `makefs-freebsd`. When the verified build configuration disables UFS write support, the suite blocks the writable cases before they create a vault. The test records unknown build configuration separately and checks writable access on the owned fixture.
Use `--suite implemented` to combine the file, frontend, and storage cases with all five Linux L08 cases.
The selection has 31 cases on each Linux host, 27 on NetBSD and 26 on each other target.
Run each selected case once. Restore package changes after the final case.
All selections use the same scripted worker, collection, cleanup, and report procedure.
The command waits for the report. It requires no model service or AI agent.
Include E10 on private copies and E11 with [isolated tool discovery](FILE_ISOLATION.md) on macOS. For S08, verify that a second keyfile creation fails and preserves the original file.
These selections do not complete filesystem, device, desktop, recovery, or native platform qualification.

To run the implemented selection on all eleven hosts, start one command:

```sh
lurker-test pilot --build BUILD_ID --host all --suite implemented
```

The planner freezes the selected keys, host assignments, storage inputs and package digests before SSH.
The coordinator observes all host identities before dispatch. It uses `parallel_hosts` from the site file.
Each worker executes only its host's planned keys with its assigned package.
The command waits for one round report with eleven individual host reports.
An unavailable host remains in the report. An unrelated host failure does not cancel the other hosts.
Check Python before dispatch. The worker checks runtime tools, permissions and selected capabilities under the host lock.
Record each unmet requirement. Keep the planned keys visible. Block dependent work and continue independent work where safe.
The report remains a development report. The complete qualification catalog is still required for `all`.

Read `qualification_round` and `qualification_report` from the console output.
The exit codes are 0 for PASS, 1 for FAIL, 2 for INCOMPLETE, and 64 for invalid input.
Use the recorded round ID with `lurker-test collect` after a coordinator interruption.
Use `lurker-test report --round ROUND_ID --output-root TEST_ROOT/pilots` to reproduce a development report offline.

Use a UTC timestamp and a random 128-bit suffix for the round ID.
Generate the suffix once. Reuse the recorded ID for collect and report.
Keep the selected release available across an SSH interruption.

### Recover Gentoo after an early failure

Use `lurker-test recover --host gentoo --round ROUND_ID` for either of the two
verified failures below. Recovery keeps the original test verdict.

For an installation attempt that failed checking an absent `/etc/machine-id`,
the command verifies the original request, package query, audit, boot and
machine lock. It requires a completed preparation failure and no transaction
directory, protected candidate or preparation process.

For an isolated S07 pilot, require a refused helper observer before the
first input, normal window close, zero surviving processes, unchanged
storage and an absent target. Check the private home and observer receipts
as the login user. Restore only the original test installation through the
locked Portage transaction after proving prior absence. Record the proof
under `recovery/gentoo`. Any uncertainty keeps the lock.

### Recover an unstarted Mac build

Use this procedure only for historical build rounds. Collect the original terminal evidence before recovery. Use the current site file and original round ID.
This command applies to a B04 failure caused by a nonprivate Cargo target directory before any native build child starts.

```sh
lurker-test recover --round ROUND_ID --host macos
```

The command verifies the original dispatch, boot, lock owner, and collected report bundle.
It requires an empty build-command record and dependency blocks for installation and installed tests.
It checks for original processes, open files, package resources, attached images, and mounts.
The command keeps the lock if a check fails. If all checks pass, it releases the original lock and saves a recovery record in the private round directory.
The original report keeps its original failed verdict. Use the separate Build tool for a new release.

## Plan and dispatch

Use this sequence for all package QA selections.

1. Identify the suite revision. Verify each package. Save its origin, size and digest.
2. Freeze the inventory, recipes, fixtures and expected case list.
3. Write the round manifest locally before the first SSH connection.
4. Check the assigned identity and worker interpreter. Acquire the host lock.
5. Check the current tools, permissions and capacity needed for testing and installation.
6. Transfer the suite and test inputs. Verify their digests and the local package digest.
7. Save the observations. Do not install, upgrade or repair prerequisites.
8. Verify the existing installation or install the supplied package. Keep the same package for recovery and lifecycle tests.

Probe native identities in a read-only first pass. Check for duplicate identities before installation on the reachable hosts.
Check each late identity against the saved inventory before dispatch.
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
| Cleanup | Close owned sessions normally. Compare the final inventory with preflight. Do not release an uncertain lease. |
| Collect | Publish host evidence on the host. Copy it to the coordinator. Verify every listed file before report publication. |

Use the same verified package for B06. Restore any installation changes after safe cleanup.
Write results to a filesystem outside the mounted test fixture.
Monitor free space during the job. Stop new allocations at the recipe limit.

### Linux vault reboot in a round

The `linux-reboot` selection runs V10 on LUKS2, LUKS1, and VeraCrypt files with a Btrfs filesystem. It also runs V10 on CryFS, Cryptomator, and gocryptfs directory vaults on a plain Btrfs image. In the site file, set `allow_reboot = true` for the disposable Linux guest. The guest must have a normal shutdown command and must accept SSH connections again after it starts.

```sh
lurker-test pilot --build BUILD_ID \
  --host debian --suite linux-reboot --case V10
```

The worker installs the saved native package once. For each case, it writes and closes a new vault. Then it opens that vault, appends data, and requests a normal reboot with the vault open. It verifies the new boot of the same kernel and checks that the old storage resources are gone. For a directory vault, it mounts the original backing image and checks its Btrfs UUIDs and ciphertext directory. It opens the original vault and compares all five hashes. The worker closes the vault and removes the fixture before the next case. It restores the initial package state at the end of the round. The round runs zero Lurker builds.

To run one format, give its full case key. For example, use `--case debian/V10/luks1/btrfs/inner/file/mixed/cli/passphrase/aes/default` for LUKS1 on Debian.

If the coordinator stops after the reboot request, use `lurker-test collect --round ROUND_ID` with the current site file. Collection uses the original request. If readback started and its result is uncertain, preserve the lock and fixture for reconciliation.

Collect the original pilot with its saved reboot request. A new pilot checks the current boot and its prerequisites directly.

### NetBSD vault reboot in a round

The `netbsd-reboot` selection runs V10 on a CGD file with FFSv2 and a CryFS directory on a plain FFSv2 image. To run one case, give its full case key with `--case`.

In the site file, set `hosts.netbsd.allow_reboot = true` for the assigned disposable NetBSD guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --build BUILD_ID \
  --host netbsd --suite netbsd-reboot --case V10
```

The script installs the saved package once. For each case, it writes and closes a new vault, opens it again, and appends data. It requests a normal reboot with the vault open. On the new boot, it checks the installed package and the release of the old mount and devices. For CGD it checks the original image and sidecar. For CryFS it mounts the original FFSv2 image and checks the original ciphertext directory. It opens the same vault, compares all five file hashes, closes the vault, and removes the fixture. After the last case, it restores the initial package state. The round runs zero Lurker builds.

For N06, verify the existing [NetBSD ZFS shutdown hook](../ENVIRONMENT_SETUP/native/netbsd/README.md#zfs-shutdown-hook-for-n06). Use the same command with `--case N06`. This case uses one CGD file with a ZFS data slice. After the append, the test records the original pool GUID and requests a normal reboot with the vault open. During shutdown the hook exports that pool. After reboot the test checks the export record and the original CGD recovery file. It requires the original pool GUID, a normal import in the ZFS history, and all five file hashes. A forced import fails the case.

If the coordinator stops after the reboot request, wait for SSH on the guest. Use the current site file and original round ID with `lurker-test collect`. Keep the original lock and fixture if the readback result is uncertain. A new pilot checks the current host and boot directly.

### OpenBSD CRYPTO reboot in a round

Set `hosts.openbsd.allow_reboot = true` for the assigned disposable OpenBSD guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --build BUILD_ID \
  --host openbsd --suite openbsd-reboot \
  --case openbsd/V10/softraid/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

This selection uses a saved TGZ and one CRYPTO file with FFSv2. The test writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the new boot it checks the installed package and the release of the original CRYPTO disk, vnode, and mount. It opens the same vault, checks the original FFSv2 identity and all five hashes, then closes and retires the fixture. At the end, the script restores the initial package state. The round runs zero Lurker builds.

If the coordinator stops after the reboot request, wait for SSH on the guest. Collect the same round with the current site file. A new pilot checks the current host and boot directly.

### OpenBSD RAID1C reboot in a round

Set `hosts.openbsd.allow_reboot = true` for the assigned disposable OpenBSD guest. Use a verified TGZ with the guest's matching runtime inventory. Reserve space for two 512 MiB files in the case work directory.

```sh
lurker-test pilot --build BUILD_ID \
  --host openbsd --suite openbsd-reboot \
  --case openbsd/V10/raid1c/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

The worker verifies the two file identities, mirror slots, array UUID and descriptor. It writes the payload, closes the array, then opens it with Auto and appends data. It leaves the mirror open for a normal reboot.

On the confirmed new boot, the worker checks the installed CLI and verifies that the old mount, session, softraid disk and both vnodes are gone. It checks both original files and the descriptor before using Auto again. Both members must be online. The worker verifies the original FFSv2 identity and five payload hashes, closes the mirror and checks resource release before retiring the fixture.

If the coordinator stops after requesting the reboot, use `lurker-test collect` with the original round ID and site file.

### OpenBSD CryFS reboot in a round

Set `hosts.openbsd.allow_reboot = true` for the assigned disposable OpenBSD guest. Use a saved TGZ with a runtime inventory that matches this guest.

```sh
lurker-test pilot --build BUILD_ID \
  --host openbsd --suite openbsd-reboot \
  --case openbsd/V10/cryfs/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default
```

The script creates a CryFS vault on a plain FFSv2 image. It writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the confirmed new boot, it verifies release of the old plaintext mount, session, and vnode. It attaches the original image and checks the original FFSv2 identity before it mounts the backing. It opens the original CryFS vault, verifies all five hashes, closes the vault, and retires the fixture. The script restores the initial package state. It runs zero Lurker builds.

To run CRYPTO and CryFS in the same package installation, give both case keys. Each case runs one reboot with its own fixture. Use `lurker-test collect` with the current site file and original round ID after a coordinator interruption.

### DragonFly BSD LUKS1 reboot in a round

Set `hosts.dragonflybsd.allow_reboot = true` for the assigned disposable DragonFly guest. Make sure that the guest accepts SSH connections after a normal reboot.

```sh
lurker-test pilot --build BUILD_ID \
  --host dragonflybsd --suite dragonfly-reboot \
  --case dragonflybsd/V10/luks1/ufs1/inner/file/mixed/cli/passphrase/aes/default
```

This selection uses a saved PKG and one LUKS1 file with UFS1. The test writes and closes the vault, then opens it again and appends data. It requests a normal reboot with the vault open. On the new boot the recovery script loads the stock DragonFly device mapper modules if they are absent. It checks the installed package and the release of the original mappings and vnodes. It opens the original vault, verifies five file hashes, and closes and retires the fixture. At the end, the script restores the initial package state. The round runs zero Lurker builds.

If the coordinator stops after the reboot request, wait for SSH on the guest. Collect the same round with the current site file. A new pilot checks the current host and boot directly.

### FreeBSD GELI reboot in a round

Use the saved package to run F06 on GELI and XFS and V10 on GELI and UFS2.
Set `hosts.freebsd.allow_reboot = true` for the assigned disposable guest.
Have the guest administrator enable the FreeBSD shutdown service for one private test mountpoint under `/var/db/lurker-lab/freebsd-shutdown-fixture/`.
The service plan must list that mountpoint for the `root` account.
Before the run, create the mountpoint with mode `0700` and give ownership to the SSH login account.
Keep the parent directory under root ownership with write access for root only.
Use an empty mountpoint and a parent without an existing `vault.img` file.
Give the service a shutdown watchdog greater than 45 seconds. The case reserves 45 seconds for other shutdown services.

```sh
lurker-test pilot --build BUILD_ID \
  --host freebsd --suite freebsd-reboot --case F06 \
  --case freebsd/V10/geli/ufs2/inner/file/mixed/cli/passphrase/aes/default
```

The worker runs both cases in order with the same installation. It uses a fresh image for each case and retires it before the next case uses the mountpoint. It saves a separate checkpoint for each reboot under the original host lock. It verifies the new boot of the same kernel and the installed CLI before readback. Each case checks five hashes in its original vault and verifies the installed package. The worker restores the initial package state after the last case. The report records one result per case and the original and new boots.

If collection stops after a reboot request, use `lurker-test collect --round ROUND_ID`. The coordinator observes that request and uses the checkpoint for its case. Completed cases keep their original results. The round runs zero Lurker builds. If readback started and its completion is uncertain, preserve the original lock and fixture for reconciliation.

### BSD VeraCrypt file reboot

Use the saved package and an assigned disposable guest with `allow_reboot = true`. Use a guest that keeps `/var/tmp` across a normal reboot and starts SSH again. Select one of these keys.

| Host | Selection | Full case key |
| --- | --- | --- |
| FreeBSD | `--suite freebsd-reboot` | `freebsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default` |
| OpenBSD | `--suite openbsd-reboot` | `openbsd/V10/veracrypt/ufs2/inner/file/mixed/cli/passphrase/aes/default` |
| DragonFly BSD | `--suite dragonfly-reboot` | `dragonflybsd/V10/veracrypt/hammer2/inner/file/mixed/cli/passphrase/aes/default` |

Pass the full key with `--case`. The test creates a private VeraCrypt file, writes and closes it, then opens it again and appends data. It keeps the append mount open when it requests the reboot. On the new boot, the test verifies the installed package, the original image, and release of the old mount, native providers, and session. It opens the same vault, verifies the native filesystem identity and all five file hashes, and closes and retires the fixture. The worker restores the initial package state. The pilot runs zero Lurker builds.

After an interruption, use `lurker-test collect` with the current site file and original round ID. Do not remove a fixture if ownership is uncertain.

### FreeBSD and DragonFly directory vault reboot

Set `allow_reboot = true` for the assigned FreeBSD or DragonFly BSD guest. Select each directory route by its full V10 key. On FreeBSD, use `--suite freebsd-reboot` and replace `ENGINE` in `freebsd/V10/ENGINE/ufs2/backing/file-backed-dir/mixed/cli/passphrase/none/default` with `cryfs`, `cryptomator`, `gocryptfs`, or `pefs`. On DragonFly BSD, use `--suite dragonfly-reboot` and replace `ENGINE` in `dragonflybsd/V10/ENGINE/hammer2/backing/file-backed-dir/mixed/cli/passphrase/none/default` with `cryfs`, `cryptomator`, or `gocryptfs`.

The test writes the payload to a directory vault on a plain filesystem image. After a normal reboot, the test verifies release of the old mounts and devices. It remounts the original image, checks the original UFS2 or HAMMER2 identity, opens the original vault, and compares the five hashes. The tests share one saved package installation. Use the current site file and original round ID to collect after an interruption.

For the [DragonFly Y07 combined reboot](platforms/DRAGONFLYBSD.md#y07-combined-directory-reboot), select `--suite dragonfly-reboot --case Y07` with a saved candidate. This case requires reboot permission. Without an assignment, use a private GPT vnode disk. Reattach the same image and verify its original HAMMER2 partition after reboot. With an assignment, verify the original disposable partition before use. All three directory engines stay open through one reboot.

### Standalone FreeBSD reboot

Use `lurker-test freebsd-shutdown --case V10` for the standalone GELI and UFS2 reboot pilot. Set `hosts.freebsd.allow_reboot = true` for the assigned disposable guest. Supply the private mountpoint, the exact product commit and installed CLI digest, and the seconds necessary for other shutdown services. The guest administrator must enable the installed FreeBSD shutdown service for that mountpoint. The pilot checks that the configured service can close the vault. It starts a normal reboot with the vault open, verifies the new boot, and compares all five hashes after reopen. The existing F06 selection uses GELI and XFS.

If the coordinator exits after it requests the reboot, keep the original operation directory and use the current site file. Read the operation ID from the directory printed by the command.

```sh
lurker-test freebsd-shutdown --resume OPERATION_ID
```

Resume verifies the saved reboot request, guest, kernel, and host lock. It uses the original installed CLI digest and committed payload to finish the readback. It sends no second reboot request and creates no new vault. If readback already started and has no verified completion record, retain the original fixture and logs for reconciliation. If readback completed, resume can finish releasing the lock and return the saved result.

If `allow_reboot` is false or absent, exclude V10, F06, N06 and Y07
on that host. An assigned guest requires the native case for that platform.

Configure the guest to mount the work and results filesystems at their assigned paths before it accepts SSH after reboot. If a mount is missing, restore the original filesystem at its assigned path. Use `lurker-test collect` with the current site file and original round ID to continue from the saved checkpoint.

## Recovery after site changes

Use a valid current site file. Its output root must point to the archive
for the original round or operation. Collection does not require the site
file to have the same digest as at launch. For example, changing the Fedora
SSH alias does not prevent collection of a Debian result.

Use the verified plan, assignments, paths, requests and evidence from the
original round. Use the current SSH alias to reconnect. Verify the recorded
machine and account before continuing. A changed alias cannot start work on
a host whose identity the coordinator has never recorded for this round.
Retain the lock and boot checks. A reboot still requires permission in both
the original assignment and the current site file.

For standalone FreeBSD shutdown recovery, use the work root recorded in
the operation manifest. Older manifests omit
this path. For those operations, supply the original FreeBSD work root
in the current site file.

## Failure and interruption

Give every recipe an argv list, expected exit, assertions, deadline, log destination, and dependency list.
Use a fixed locale and UTC. Keep the real OS clock and secure random generator for product operations.
Never put generated secrets in argv, logs, or the report.
Use private pipes or the tested terminal prompt for credentials.

Commit the job identity on the host before launch. Use one launch token per host and round.
On reconnect, read the persisted token and worker state before any dispatch decision.
Follow the [adaptive polling rules](ROUND.md#adaptive-ssh-polling). Keep the last observed case state while SSH is unavailable.
Each worker writes a receipt on its host when a case finishes. During normal polling, the coordinator prints the last reported case, count and time and saves them in `launch/HOST/progress.json`.
A pending snapshot can show RUNNING for that case. Only verified evidence can establish a completed result. If a worker dies before it publishes the bundle, local receipts may be absent from the central report. Apply the [six case statuses](REPORT.md#classify-each-planned-key).
If the coordinator exits, use `collect` with the same round ID.
Collect terminal receipts without rerunning tests. Preserve the first failed observation.
Use a new round ID for a new test attempt.

For a timeout during storage I/O, stop observation at the deadline.
Keep the lock, process identity, fixture, and native resource state.
Do not force an unmount, detach a provider, or reboot to obtain a terminal result.
Stop dependent cases. Continue work on independent hosts.
At the fixed collection deadline, publish all planned hosts. Preserve each verified outcome and each known prerequisite block.
Under the new contract, mark each unresolved selected key ERROR and identify the cause. A temporary disconnect alone does not change the result.
A later collection can publish a new report revision from the same round.

## Adaptive SSH polling

Use this policy for qualification rounds and pilots. Each detached worker runs its tests and saves results and logs locally.
The worker must be able to continue ordinary tests without an SSH connection. Keep the separate checkpoint rules for planned reboots.

The coordinator uses short SSH connections. Schedule each host independently.

| Condition | Coordinator action |
| --- | --- |
| The worker is running. | Check its status again in 60 seconds. Use the same interval for builds and tests. |
| The SSH connection fails temporarily. | Retry automatically after 30, 60, 120, then 240 seconds. Wait 300 seconds for each subsequent retry. Reset the delay after a successful connection. |
| The worker has finished. | Collect and verify the results and logs. Stop polling that host after verification. |

Keep the last known worker state separate from the connection status. A lost reply does not change a test verdict.
If the launch reply is lost, check the saved launch token and worker state on reconnect. If a transfer stops, retry collection.
Do not repeat a build or test because SSH failed. A temporary interruption must not require a separate `collect` command.

Keep the original round deadline. At that deadline, stop automatic retries and publish a snapshot that includes every planned host.
Use the same round ID to collect late evidence and publish a new snapshot.

### Collection safeguards

1. Budget connection, observation and transfer time against the
   [operation limits](CASE_SELECTION.md#dependencies-and-limits) and the remaining
   round time. Persist the last contact, attempt count, original deadline,
   launch token and last confirmed progress for each host.
2. Recover initial contact, a lost launch reply, a failed status request
   and an interrupted copy separately. Recheck the assigned machine,
   account, claim and boot. Apply the [site change rules](ROUND.md#recovery-after-site-changes).
   Launch only if the original request has no worker or pending claim.
   On uncertain ownership, keep the lock. Never repeat the last action.
3. In `collection.py` and `evidence_transfer.py`, let each target transfer
   into its own temporary directory. Verify each complete bundle before
   publication. Keep only the shared publication step under the short lock.
   Reuse the existing publication lock. Repeated identical evidence counts
   once. Quarantine conflicting evidence. Preserve prior accepted bytes.
4. On coordinator restart, use `collect` and the recorded job. Keep the
   same package and plan. Apply the [reboot checks](#execute-the-normal-reboot-cases)
   only to authorized checkpoints. Recover a pending transfer from a
   completed worker even when another host is unavailable.

## Execute the normal reboot cases

Use the saved-package round procedures for [Linux vaults](ROUND.md#linux-vault-reboot-in-a-round), [NetBSD vaults](ROUND.md#netbsd-vault-reboot-in-a-round), [OpenBSD CRYPTO](ROUND.md#openbsd-crypto-reboot-in-a-round), [OpenBSD CryFS](ROUND.md#openbsd-cryfs-reboot-in-a-round), [DragonFly LUKS1](ROUND.md#dragonfly-bsd-luks1-reboot-in-a-round), [FreeBSD GELI](ROUND.md#freebsd-geli-reboot-in-a-round), and [FreeBSD and DragonFly directory vaults](ROUND.md#freebsd-and-dragonfly-directory-vault-reboot). Use the [standalone FreeBSD procedure](ROUND.md#standalone-freebsd-reboot) for separate native checks. The coordinator stays on the original machine while the assigned guest restarts. Share the host lock, native reboot request and new-boot checks through `common/`. Never invoke Setup.

1. Freeze the [host permissions](SCOPE.md#host-permissions) before dispatch. Exclude normal reboot cases unless the guest has `allow_reboot = true`. An assigned host requires an executable native case.
2. On the old boot, verify the installed candidate, the shutdown configuration, and the assigned fixture. Write and append the fixed payload. Save the five expected hashes and the original mount and backing identities outside the vault.
3. Record the original case, operation token, boot identity, and reboot request before the guest restarts. An interrupted coordinator observes that request under the same lock. It does not repeat the writes or send a second reboot.
4. Verify the same guest, a new boot, and the expected kernel. Verify the installed candidate again. Use the platform adapter to verify release of the original native resources before the ordinary reopen.
5. Verify the same backing fixture and five hashes. Close and retire the fixture. Save the case evidence. Release the host lock after the round finishes and verifies package and fixture cleanup.

When a host has more than one reboot case, run the cases in the frozen order under the same package installation and host lock. Give each case its own fixture, saved checkpoint, and reboot request. Start the next case only after the preceding case releases its resources and records its result. Carry the current confirmed boot into the next case. Keep all observed boot IDs in the host receipt. An uncertain fixture or unverified boot blocks further reboots on that host.

For normal reboot cases, keep the package transaction under the original lock while the guest restarts. The native reboot command records that lock and kernel in a root-owned directory. After the coordinator verifies the new boot, the native handoff records its identity under the same lock. Package checks and cleanup can then use that boot. A different kernel, a different lock, or a later unconfirmed boot must stop the package operation. Verify the installed bytes and the initial package state with the native package checks. Remove the handoff record when the original lock is released.

For Linux LUKS2, LUKS1, and VeraCrypt on Btrfs, save the append-phase fixture record while its mount is open. On the confirmed new boot, verify the original image and the release of its device mapper, loop device, and process references before reopening it. Use the current boot in the mount and loop observations. Apply this transition only to a reboot fixture. Use the registered V10 cases to verify the original payload and recovery on each host. Record the native outcome separately for each host and route.

For Linux CryFS, Cryptomator, and gocryptfs, keep the original plain Btrfs backing image across the reboot. Verify release of the original loop and the plaintext mount. Mount the same backing image without formatting it. Match both Btrfs UUIDs and the original ciphertext directory before the normal reopen and the five hash checks.

For NetBSD CGD on FFSv2, keep the original image and its CGD sidecar across the reboot. Verify release of the CGD device, the vnode device, and the old mount before reopen. Check the original FFSv2 filesystem identity on the new mount.

For NetBSD CryFS, keep the original plain FFSv2 image. Verify release of the old plaintext mount and vnode device. Mount the same image, check its FFSv2 identity and the original ciphertext directory, and open the vault.

For OpenBSD CRYPTO on FFSv2, verify that the old mount, vnode, and CRYPTO disk are gone. Use the original lock for administrator mount observations on the confirmed new boot. Verify the original image and FFSv2 filesystem on reopen.

For [OpenBSD RAID1C on FFSv2](ROUND.md#openbsd-raid1c-reboot-in-a-round), preserve the original file pair and descriptor. Check release of both vnodes and the softraid disk before reopening with Auto. Verify each original file in its online mirror slot and match the original FFSv2 identity.

For OpenBSD CryFS, verify that the plaintext mount and the root-owned CryFS session are gone. Attach the original backing image to its vnode. Check the original FFSv2 identity before mounting it. Match the ciphertext directory and verify the five file hashes after reopen.

For DragonFly LUKS1 on UFS1, load the stock device mapper on the confirmed new boot. Check the original image and LUKS1 parameters. Verify release of both old mappings, their vnodes, and the original mount before reopen.

For [BSD VeraCrypt file reboot cases](ROUND.md#bsd-veracrypt-file-reboot), keep the original image and empty mountpoint directory across the reboot. Compare the native mount, provider, and session observations with those from before vault creation. Use the confirmed new boot for the native mount observation. Reopen the same image and match its filesystem identity and original header digests. Use UFS2 on FreeBSD, FFSv2 on OpenBSD, and HAMMER2 on DragonFly BSD.

For FreeBSD and DragonFly directory vaults, keep the original plain backing image across the reboot. Verify release of the old plaintext mount, session, and backing device. Mount the same image and check the filesystem and ciphertext directory identities before reopen. FreeBSD uses UFS2 and DragonFly uses HAMMER2. If the original session remains, save the failure and retain the fixture under the original lock.

Run each authorized reboot route once. Y07 uses a private virtual disk and
requires reboot permission. It requires no separate disk assignment.
