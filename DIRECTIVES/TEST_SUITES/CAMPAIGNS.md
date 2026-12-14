# Separate qualification campaigns

Use `--disposable` for each campaign. Confine full storage (C01) and
I/O errors (C02) to bounded private fixtures. Abrupt power loss (C06)
also requires [hardware stress permission](SCOPE.md#host-permissions).

Select these independently of the ordinary eleven-host round. Use the installed candidate and a disposable fixture for each method. Record the original committed bytes, requested operation, observed status, recovery method and final bytes.

Use the same verified release package for ordinary storage tests and subsequent full-storage, I/O fault and crash tests on that target. Identify its digest in each campaign result. An administrator-supplied disposable copy must contain that release. Verify the installed files after restart before checking the recovered data. Keep the separate campaign result and its own fixture and cleanup records. See [candidate reuse across runs](BUILD.md#candidate-reuse-across-runs).

Require explicit checks for the fault target, the observed error or exit, and the recovered committed bytes. These checks must execute under the supported interpreter settings. If a script cannot enforce them, it must stop before injecting a fault.

| Campaign | Procedure and acceptance |
| --- | --- |
| Full backing store and I/O faults | Run `scripts/test-folder-fault.py` for a full backing store. Run `scripts/test-folder-io-error.py` for a native Linux I/O error. Record the operation that failed and verify the committed data after reopen. Record failed worker exits and final cleanup. Exclude DragonFly full-storage workloads. |
| Abrupt power loss | The administrator supplies an isolated disposable host and the external power cut. The suite writes and commits test data on that host, then verifies the data after restart. Record ordinary reopen and any copied-image repair separately. In the project lab, the administrator can use the [disposable guest procedure](POWER_LOSS.md) to prepare, power off, and restart a verified copy. Keep the primary guest intact. |
| Browser profile | On supported Linux and BSD fixtures run the installed CLI with `scripts/test-backends.py --firefox` or OpenBSD RAID1C's `scripts/test-openbsd-raid1c.py --owner-user --firefox`, supplying the browser path. As the invoking user write a generated value from a loopback page, close and reopen the vault, then read it in a second Firefox process. |
| Release signature | Use a disposable signing identity. Verify the signed full inventory and a single downloaded artifact. Alter a copy of the inventory and a copy of an artifact independently and require rejection. On OpenBSD verify that an unenrolled signer is rejected, the enrolled intact package is accepted, and a modified copy fails native verification. |
| OpenBSD RAID1C descriptor | Remove only the descriptor on a closed fixture. Auto must refuse without changing either member. Reopen with explicit membership, restore the private descriptor, then verify Auto and both payload reads. |
| macOS Cryptomator mountpoint | On unexpected FSKit detach require plaintext writes to the underlying directory to fail. Verify explicit recovery preserves a replacement and restores permissions only on the verified original. Use C07. |

## Physical Mac Cryptomator fence

Use C07 separately from the [R03 worker loss tests](REGRESSION.md).
Keep all three [Mac permissions](SCOPE.md#protect-the-physical-mac) false.
Only the private APFS fixture is disposable.

```sh
lurker-test campaign --config site.toml --packages ./packages --host macos --campaign cryptomator-fence --disposable
```

The installed CLI selects `Contents/Helpers` before `LURKER_BACKEND_DIR`.
See `private_program` in [folder.rs](../../crates/lurker-core/src/folder.rs).
The wrapper in `scripts/test-cryptomator-fence.py` cannot own that JVM.
It still returns exit 2 for the installed app. C07 uses the installed
helper unchanged. Do not substitute a development CLI or a VM.

1. Create a vault on a private APFS image. Mount it through FSKit.
   Commit and sync an 8192-byte file and the same bytes in SQLite WAL mode.
   Keep the writer open during the fault.
2. Check the image, mount, session, fence, supervisor and JVM twice.
   Check their native process identities and the installed file digests.
   Send SIGKILL with the original JVM audit token. Never signal a session PID.
   If the host cannot prove ownership or use the token, block the test.
3. Require the SIGKILL result and automatic FSKit detach. Verify mode 000
   and denied file creation. Move the original directory and create an
   empty replacement. Require the CLI to refuse fence restoration.
   Check both inodes and modes. Confirm the original still denies writes.
4. Remove only the verified empty replacement. Put the original back.
   Require explicit close to restore mode 0750 and report the failed worker.
   Verify the archived result. Reopen and check the exact file, SQLite row
   and database integrity. Close normally and verify the original permissions.
   Check image release and the installed files. Retain unresolved fixtures.

## Linux storage campaign commands

Assign one disposable Linux host in the eleven-host site. The examples use Debian.
Use the same package directory as the ordinary round. Run each command separately.
Give the `--disposable` option only for a host that you can use for fault tests.

```sh
lurker-test campaign --config site.toml --packages ./packages --host debian --campaign full-storage --disposable
lurker-test campaign --config site.toml --packages ./packages --host debian --campaign io-error --disposable
```

Each command checks the assigned package and uses one B05 and B06 cycle.
The worker verifies the installed CLI and the product revision before the fault.
It uses a new fixture for each case. The worker archive supplies the scripts.
The worker does not need a source checkout.

The coordinator stores the plan and reports under `campaigns/<round-id>/` in the site output directory.
Use `lurker-test collect --config site.toml --round <round-id>` to resume collection.
The full report shows each revision under **Campaigns and controls**.
These cases do not change the ordinary QA totals.

## Full backing store

C01 runs create and append for gocryptfs, CryFS and Cryptomator.
The worker mounts a private 16 MiB tmpfs under `/tmp/lurker-folder-fault-*`.
It checks for ENOSPC and verifies the committed files and SQLite rows after reopen.
It removes the mount only after a successful result, a closed vault and a matching mount identity.
If the worker cannot verify cleanup, it retains the fixture and records the problem.

Campaign `debian-full-backing.7rPwpu` used product `782f51a6` and the installed DEB from pilot `pilot-20261210T160136Z-03e36715`. All six create and append cases passed across gocryptfs, CryFS, and Cryptomator. Each reported `ENOSPC` and preserved both the original and resumed commits. All three append cases preserved the original file prefix after reopen. CryFS accepted the append bytes, reported `ENOSPC` at `fsync`, and reported an unsuccessful close while full. The test recorded the backend exit evidence and verified a subsequent clean close. All native mounts closed. The original package inventory was restored and the host lock was released.

## Injected I/O error

C02 runs once for each of the same three backends.
Supply loop devices, the device mapper linear and error targets, and `mkfs.ext4`.
Each case needs 64 MiB for a new image in `/var/tmp`.
The script uses root access for the image and runs the vault operations as the login user.
It checks for EIO on the device and at the vault. It restores the original mapping.
It verifies the original file, the SQLite row and a new file after normal reopen.
It records the cleanup of the mount, mapper and loop device.

Stock Debian campaigns `debian-folder-io-error-repeat.UDnfjB` and `debian-folder-io-error-exact-repeat.qFRq2B` used suite script `4eba77fd` and product `782f51a6`. Each engine returned `EIO` while opening a new file. Both runs recovered the same file hashes and the original SQLite row. The three result files matched byte for byte between the runs. Both runs released their mounts, mappers, loops, and host lock. The operator restored the original package inventory.

## Browser profile

Select one disposable host. Install `firefox` or `firefox-esr` on its command search path.
The worker starts a new headless profile as the login user. It uses a loopback page.
It closes and reopens the vault before a second Firefox process reads the saved value.
The report compares both value hashes, the browser digest and the login UID.

```sh
lurker-test campaign --config site.toml --packages ./packages --host debian --campaign firefox --disposable
```

C05 uses the following routes. The OpenBSD route also checks the invoking user's file ownership and degraded recovery.

| Host | Backend |
| --- | --- |
| Linux | gocryptfs |
| FreeBSD | GELI |
| NetBSD | CGD |
| OpenBSD | RAID1C |
| DragonFly BSD | LUKS1 |

Campaign `debian-browser-profile.u9cTT2` ran Firefox ESR 153.9.0 on stock Debian with the installed DEB for product `782f51a6`. All 14 cases passed. The first browser process stored the test value. After a normal vault close and reopen, the second process returned the same value. The final native mount check found no fixture mounts. The lab operator removed the temporary Firefox packages and restored the initial package inventory. The host released its lock.

## Abrupt power loss

Use C06 only on an isolated disposable target with persistent work, result,
and lock directories. Arrange the external controller first. Set
`allow_hardware_stress_tests = true` for that target in the campaign configuration.
Use a separate configuration for ordinary rounds. The example assumes that
the FreeBSD entry refers to the disposable target.

```sh
lurker-test campaign --config site.toml --packages ./packages --host freebsd --campaign power-loss --disposable
```

C06 uses GELI on FreeBSD, CGD on NetBSD, softraid on OpenBSD, LUKS1 on
DragonFly BSD and gocryptfs on Linux. It excludes macOS. It does not issue
a shutdown, operate hardware, manage guests or invoke an external command
to cut power. The administrator owns the controller and the assignment.

1. The worker creates a vault and mounts it. It commits a file and a SQLite
   row. It leaves a second row uncommitted and the writer active.
2. The coordinator publishes one private
   `campaigns/<round>/launch/<host>/reboot-<case-key-sha256>/power-ready.json`
   under the output root. The ticket identifies the campaign, machine, boot,
   case, writer PID, payload digest, checkpoint digest and expiry.
3. The controller must independently verify the intended disposable machine,
   boot, campaign, live writer command and PID. It must reject expired or
   repeated tickets. The ticket expires 15 minutes after acknowledgement.
   The writer has a 20-minute time limit. Times use Unix nanoseconds.
4. After a confirmed abrupt cut, the controller must atomically publish
   `power-event.json` beside the ticket before it restarts the target.
   Supply exactly four fields. Set `ticket_sha256` to the lowercase SHA-256
   digest of the original ticket bytes, `event` to `abrupt-power-off`,
   `workload_alive` to true and `cut_ns` to the measured integer cut time.
   The controller is a trusted source of event evidence. The digest binds
   the event to a ticket. It does not authenticate the controller.
5. The coordinator checks the original lock, machine, kernel and new boot.
   No event or a new boot without evidence blocks readback. Keep the
   fixture and lock for review if ownership or cleanup is uncertain.
   Never supply a hand-written event or infer a power cut from an SSH error.
6. The worker verifies the installed files. It opens the vault normally,
   copies the database and available WAL and SHM files before SQLite opens
   them, checks both committed hashes and database integrity, checks that
   the second row is absent and closes the vault. Keep the raw copies on
   the private target. The report contains their sizes and hashes.
   Keep any repair attempt separate.

### Historical lab evidence

Campaign `freebsd-abrupt-poweroff.ygA6WH` used an isolated FreeBSD 15.1 guest copy and the staged artifact for product `ff6bfb9f` from pilot `pilot-20261210T145126Z-8385d079`. The worker committed a file and one SQLite row inside a GELI vault. It confirmed file and directory syncs and kept SQLite open. The lab operator cut power to that copy and verified a different boot time after restart. Normal reopen recovered the expected file hash and SQLite row hash. SQLite integrity was `ok`. The uncommitted row was absent. The vault closed normally. The original guest stayed online with the same definition and disk. The lab operator shut down the copy and removed its isolated network after the checks. The copy and the recorded evidence remain available for review.

## Release signature console procedure

Install `gpg`, `gpgv` and `gpgconf` on the coordinator.
Select at least two package hosts. The file names must be different.
The first host supplies the file for the single download test.

```sh
lurker-test signatures --config site.toml --packages ./packages --host freebsd --host debian
```

The command needs space for two copies of each package and an extra copy of the first package.
It uses a disposable signing key. It checks the complete inventory and the single download.
It changes a copy of the download and a copy of the signed inventory in separate checks.
It verifies the originals again and stops the disposable key agent.
The command saves the logs under `signature-evidence/<run-id>/` and updates the full report.
The OpenBSD native signature check is a separate procedure.

Campaign `release-signature-console.YU4TR8` passed with the native FreeBSD package from pilot `pilot-20261210T140613Z-46cc5ca4` and the source archive for product `ff6bfb9f`. The package hash matched the pilot's install receipt. Full verification, single-download verification, and final verification returned zero. The altered artifact failed its checksum check. The altered inventory failed its signature check.

### OpenBSD native package signatures

Assign a disposable OpenBSD host with `signify`, `pkg_sign`, `pkg_add` and `pkg_info`. Run C03 from the coordinator. The worker inspects the supplied package before the native checks.

```sh
lurker-test campaign --config site.toml --packages ./packages --host openbsd --campaign signatures --disposable
```

The command runs the native package installer in dry-run mode. It verifies refusal before enrollment, acceptance after enrollment, and signature mismatch after one change to a copy. It checks the package database and removes the temporary public key.

Campaign `openbsd-package-signature-console.73nt42` passed on stock OpenBSD 8.0 with a synthetic native package. The intact package was accepted after enrollment. Native `signify` reported a signature mismatch for the changed copy. The package database stayed the same, and the temporary public key was removed. Acceptance for the Lurker package remains open until the native package build passes.

## OpenBSD RAID1C descriptor recovery

Assign a disposable OpenBSD host with an idle softraid controller and unused vnode devices.
C04 uses two new 128 MiB file members under `/tmp`. Run the command on the coordinator.

```sh
lurker-test campaign --config site.toml --packages ./packages --host openbsd --campaign raid1c-descriptor --disposable
```

The command writes and closes a new mirror. With its descriptor held aside, Auto must refuse. Explicit membership must open both original members and recover the file and SQLite data. The command closes the array and restores the original descriptor. It opens the array with Auto and reads the data again. The worker records all ten steps and compares the original file hash with the hashes from both reopens.

Control `openbsd-raid1c-descriptor-repeat.5AjFxY` passed all ten steps on stock OpenBSD 8.0 with the archived debug CLI from product `829a66f6`. Both member devices were online during the explicit reopen. The native mount and device state returned to its initial state. The current installed-package result remains open.
