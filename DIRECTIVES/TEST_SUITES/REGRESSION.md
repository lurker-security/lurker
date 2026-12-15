# Application and recovery regressions

Use a fresh owned fixture for each case. Apply the fixed selection below, even when the changed file belongs to another component.
Use the installed product. R05 belongs to [Build source validation](../BUILD_AND_PACKAGING/CHECKS.md#source-validation) and has no package QA row.

| ID | Selection and action | Pass condition |
| --- | --- | --- |
| R01 | On each host, use the default native file vault as a profile directory. Create a SQLite WAL database. Commit a fixed row. Close the application before locking the vault. | Reopen normally. Require the original row and a successful integrity check. Insert another row, close, reopen and verify both rows in order. |
| R02 | On each default directory vault, replace a small preferences file through write, fsync, rename and parent sync. Repeat after reopen. | Read exactly the last committed bytes. Verify an unrelated file and the file count. No temporary plaintext remains. |
| R03 | On each supervised directory engine, stop only the identified test worker after a committed write. Request an ordinary close. | Report the abnormal exit or missing terminal result. Preserve the failed session evidence. After documented recovery, verify the committed bytes. |
| R04 | On each Linux distribution and BSD, invoke `session-close` on the default native file backend. Supply its explicit type and absolute source. | With consumers stopped, the authorized hook exits zero without a prompt. A busy attempt gives an error and preserves the mount. |
| R05 | Build only. Run the bounded-close control from `lurker/crates/lurker-cli/src/session_close.rs` on the R04 hosts. | A deadline expires with the worker still alive. The CLI contract reserves 124 for an unfinished close. Record the worker observation. |
| R06 | On each host, use the desktop to reopen a default file vault made by the CLI. Append through the mounted filesystem. Close in the desktop. | The CLI reopens the same bytes. Verify actual helper identity and normal close at both boundaries. |
| R07 | On each host, supply a password with leading/trailing spaces and Unicode. Test empty input and cancellation in the applicable prompt. | The exact valid password unlocks the vault. Invalid or cancelled input leaves no new published target. Logs contain no secret. |
| R08 | On each keyfile-capable disk backend, create with a binary keyfile. Use a clone of the keyfile, then a changed keyfile. | Identical bytes unlock. Changed bytes within the consumed range fail. Verify payload and final inventory. |

For R01, require WAL mode and synchronous FULL. Use one integer primary key and one text value.
Commit row `(1, 'first')` before the first close. Commit `(2, 'second')` after the first reopen.
Compare both ordered rows after the second reopen. Require `PRAGMA integrity_check` to return only `ok`.
For R02, use the UTF-8 bytes `first` and `second` without line endings. Preserve the separate sentinel file.
For R03, use gocryptfs, CryFS and Cryptomator only on OS profiles that admit them.
Record the PID, birth identity, expected exit, actual exit and archived result.
Do not treat a missing mount row as proof of a successful backend exit.
For R07, cancel during a fresh create prompt. Test invalid unlock against an existing closed fixture.
For R08, include zero and newline bytes in the keyfile. Use a private file with restrictive permissions.

Use `tools/lurker-lab/scripts/checks/test-backends.py` for the application and terminal workloads.
Use `tools/lurker-lab/scripts/checks/test-folder-crash.py` for process-loss expectations.
Run real mount and process controls in the assigned host environment.
Keep native, staged, installed, helper/callback and interactive results in their actual evidence classes.
Use only generated profiles and credentials. Never open the operator's browser profile, keyring or application database.

## R01 SQL workload

Use `run_sqlite_profile()` in `tools/lurker-lab/src/lurker_lab/suites/storage/sqlite_profile.py` for the fixed SQL actions.
The caller must first admit its generated database file on the assigned native mount.
Supply one idle SQLite connection. The workload closes that connection before it returns.
It does not open a database path, mount storage, repair data, or grant product qualification.

The write phase requires an empty schema. Create one `profile` table with an integer primary key and text value.
Commit `(1, 'first')`. The append phase first verifies that row, then commits `(2, 'second')`.
The verification phase requires both ordered rows. Require WAL mode and synchronous FULL.
Check integrity in every phase. Refuse an attached database, changed schema, unexpected row, or lost WAL mode.
Keep the first failed action when normal connection close succeeds later.

Run `test_sqlite_profile.py` for real SQLite controls, including three separate native processes.
Run R01 with `--suite regression` on Linux and BSD. On macOS use `--suite macos-preferences` for the Apple image lifecycle.
On NetBSD, use CGD and journaled FFSv2. Record the original vnode and CGD identities, the FFSv2 identity, and active WAPBL in each mounted phase.
On OpenBSD, use CRYPTO and FFSv2. Record the original vnode and CRYPTO member, the native mount ID, and the FFSv2 identity in each mounted phase.
Use the native case receipt to verify lifecycle and cleanup.

SQLite WAL reference: https://www.sqlite.org/wal.html

SQLite synchronous reference: https://www.sqlite.org/pragma.html#pragma_synchronous

## R02 preferences workload

Use `run_preferences_phase()` in `tools/lurker-lab/src/lurker_lab/suites/storage/mounted_preferences.py`.
Supply a held native descriptor for the assigned plaintext mount. Run `first`, close and reopen the vault, then run `second`. Close and reopen again for `verify`.
The write phases sync the temporary file, replace the preferences file by rename, then sync its parent. The second phase first verifies the original bytes and the sentinel. The last phase checks that exactly two files remain and verifies both digests.
Require one R02 case for each directory engine in the host profile on its default backing filesystem. Count each case by its full key before dispatch.
On macOS, record valid AppleDouble metadata for the two published files. Count the two payload files and reject any extra entry for the temporary file.
Use `test_mounted_preferences.py` for the file-operation and ordering controls. Run `lurker-test pilot --config site.toml --packages ./packages --host macos --suite macos-preferences` for the installed gocryptfs, CryFS, and Cryptomator cases on the default native APFS backing. The worker identifies the writable FSKit mount and runs the three phases as the test login. It records the two file digests and verifies normal close after each phase.

On a Linux test host, select `--suite linux-preferences`. Verify native FUSE access and the installed Btrfs tools. The suite creates a private plain Btrfs image and checks the original loop device. It runs the directory engines and all three phases as the test login. It verifies normal close, then releases the Btrfs backing and removes the image.

On FreeBSD, select `--suite regression` or `--suite freebsd-profile`. Run gocryptfs, CryFS, Cryptomator, and PEFS on a private plain UFS2 memory disk. Use native FUSE for the first three engines and the matching PEFS module for PEFS. The suite uses administrator authority for the backing image and PEFS commands. Run all three preferences phases as the test login. Verify normal close before the suite detaches and removes the UFS2 image.

On NetBSD and OpenBSD, select `--suite regression`. Run CryFS on a private plain FFSv2 image. The suite records the original image, vnode unit, and filesystem identity. On OpenBSD, the suite uses passwordless `sudo` for the installed CryFS commands and reads the native mount and session state with administrator authority. On both hosts, run all three preferences phases as the test login. Verify normal close before the suite detaches the vnode and removes the FFSv2 image.

On DragonFly, select `--suite regression`. Run CryFS, gocryptfs, and Cryptomator on separate plain HAMMER2 images. The suite records the native DATA filesystem identity for each image. Use passwordless `sudo` for CryFS creation and for each mount and unmount. Create gocryptfs and Cryptomator vaults as the test login. Run all three preferences phases as the test login. Verify normal close before the suite detaches the vnode and removes its image.

## R03 folder worker recovery

Select `--suite regression` on an assigned Linux test host. The suite runs one installed case for each of gocryptfs, CryFS, and Cryptomator. Use native FUSE, Python with SQLite, and Linux PID file descriptor support.

The script commits fixed file and database data in a new vault. It identifies the original worker and sends SIGKILL through its PID file descriptor. It uses ordinary CLI close with the original ciphertext path. Require a failed close, an archived record for the original session, and evidence of the worker signal or of the missing exit result. Reopen the original vault. Verify the file bytes and the database before normal close.

On DragonFly BSD, select `--suite regression` or `--suite dragonfly-platform`. Run gocryptfs, CryFS, and Cryptomator on separate plain HAMMER2 images. After the fixed files are synced, match the live worker to the native mount and the original monitor. Send SIGKILL to the worker and check its exit status. Run the installed CLI unmount command with the original ciphertext directory. Require exit 1, a diagnostic that reports SIGKILL, and the original failed session archive. Reopen with Auto. Verify the original bytes, append the fixed data, and verify all five final hashes after another reopen. Close normally and release the backing. Native installed results remain open.

On FreeBSD, select `--suite regression` for gocryptfs, CryFS, and Cryptomator. On NetBSD, select it for CryFS. Use a separate plain UFS2 image for each case. Match the original mounted session to the worker and monitor. Verify the exit signal before the ordinary CLI close. Check the failed session archive and the cached mount table before access to the mountpoint. After a confirmed release, reopen the vault, verify and append the fixed bytes, and verify all five final hashes after another reopen. If the product retains an active session, keep the fixture and report the failure. These four cases still need native installed results.

On OpenBSD, select `--suite regression`. The case opens installed CryFS on a private FFSv2 image and writes the fixed files as the login user. The administrator observer uses the original fixture transaction, mounted filesystem and root-owned CryFS journal to identify the worker and its monitor. It checks their native start times, root credentials and parent relationship before the fault. It runs the same cached-mount and failed-session checks as the other BSD cases. Reopen the original vault, append the fixed data and verify all five final hashes. The case requires an installed native package.

On the physical Mac, select `--suite macos-preferences --case R03`.
Use a separate plain APFS image for gocryptfs, CryFS and Cryptomator.
Write and sync the fixed files through the local FSKit mount. Match the
image, mount, session, supervisor and its only child twice. Check the
installed executable digests, arguments, user IDs, start times and Darwin
task audit tokens. Send SIGKILL only with the original worker token.
Block the case if the host cannot prove ownership or send the signal.
Never use a PID as the signal target.

Use the installed CLI to close the original ciphertext path. Require exit 1,
the failed session archive and a matching signal or missing result diagnostic.
Check the original mount directory and release of both processes before
reopen. Use Auto to verify and append the fixed bytes. Reopen again and
compare all five hashes. Close normally and release the backing image.
Keep the [Cryptomator fence campaign](CAMPAIGNS.md) separate.
Follow the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac).

## R04 configured close

Select `--suite regression` on a Linux host with device mapper encryption and Btrfs. The suite creates a default LUKS2 file vault. After creation, it gives the administrator ownership of the source directory and checks that the original container stays in that directory.

The suite keeps a process in the original mount and runs `sudo -n -- /usr/lib/lurker/bin/lurker session-close --type luks -- "$source"`. Require a busy error. Verify the same mount, device chain, source and payload. Then release the process from the mount and run the same command. Require exit zero with no input. Verify every reopened payload and release the native resources before removing the fixture.

On FreeBSD, select the same suite. The administrator creates the GELI file vault in an administrator-owned source directory with a writable UFS2 payload. Use `sudo -n -- /usr/local/bin/lurker session-close --type geli -- "$source"` for both close attempts. Check the original vnode, memory disk, GELI provider and UFS2 mount after the busy refusal. After the successful close, verify release before the next reopen.

On NetBSD, the suite creates the CGD vault in an administrator-owned source directory. The image and its CGD parameter file stay in that directory. Use `sudo -n -- /usr/pkg/bin/lurker session-close --type cgd -- "$source"` for both close attempts. Check the original mount, vnode disk and CGD mapping after the busy refusal. Check the FFSv2 identity after each reopen and verify that the CGD and vnode units are clear after each close.

On OpenBSD, the suite creates the CRYPTO vault in an administrator-owned source directory. Use `sudo -n -- /usr/local/bin/lurker session-close --type softraid -- "$source"` for both close attempts. After the busy refusal, check the original FFSv2 mount, vnode member, CRYPTO volume, and payload. After each successful close, check that the original CRYPTO disk is absent and that no vnode or process uses the container.

On DragonFly BSD, select the same suite. The suite creates the default LUKS1 file vault with UFS1 in an administrator-owned source directory. It uses a canonical mountpoint with fewer than 80 bytes. Use `sudo -n -- /usr/local/bin/lurker session-close --type luks1 -- "$source"` for both close attempts. Verify that the two original vnodes hold the container and its private LUKS1 metadata. Check the dependencies and segment lengths of the linear and crypt mappings. Match the mounted filesystem ID to the UFS1 superblock. The stock component run with product `223bfa40` verified the busy refusal, the successful close without a prompt, and the release of both vnodes and mappings. The full console result remains open.

## R05 bounded close control

See [Build source validation](../BUILD_AND_PACKAGING/CHECKS.md#source-validation) for the bounded close control. Package QA uses R04 to verify installed native close behavior.

## R07 credential entry

Select `--suite regression` on Linux and BSD or `--suite macos-preferences` on the shared Mac. Create a private CryFS vault on the default directory backing. Send its password through one private terminal. Use a generated password with spaces at both ends and Unicode text. Verify that the same password opens the original vault and that normal close releases the mount.

On all hosts, remove the spaces from the valid password and try to open the closed vault. Repeat with empty input. Cancel the first prompt for a new vault. Require exit code 1 for each refusal. Verify that no plaintext mount or cancelled vault exists and that the original directory identity is the same. Withhold the output from all password prompts.

## R08 binary keyfiles

Select `--suite regression` to run the file-backed cases. On Linux, use LUKS, LUKS1, and VeraCrypt with Btrfs. On FreeBSD, use GELI and VeraCrypt with UFS2. On OpenBSD, use VeraCrypt with FFSv2. On DragonFly BSD, use LUKS1 with UFS1 and VeraCrypt with HAMMER2. Make three private keyfiles. The original file has a zero byte and a newline byte. The second file has the same bytes. The third file differs in the first byte.

Create the vault with the original file. Open it with the identical copy and verify the normal mounted payload. After the first close, try the changed keyfile. Require the native authentication refusal. Verify that the encrypted image is the same. Verify that the host released the mount and its native storage devices. Open the vault again with the identical copy. Verify the payload and the original keyfiles before cleanup.

On the shared Mac, select `--suite macos-preferences` for the file-backed VeraCrypt case with exFAT. Apply the same changed-keyfile refusal and recovery checks. Verify the native volume and payload, and release the mount after each successful open.

## Separate campaigns

The ordinary round uses orderly shutdown on assigned guests.
Use the [separate power-loss campaign](CAMPAIGNS.md#abrupt-power-loss) on an assigned disposable target with an external controller.
Keep full storage and injected I/O errors in the bounded campaigns in [separate campaigns](CAMPAIGNS.md).
Do not schedule those campaigns from the eleven-host entry point.
Show these scope limits in the report. A passing ordinary round has no crash-durability claim.
