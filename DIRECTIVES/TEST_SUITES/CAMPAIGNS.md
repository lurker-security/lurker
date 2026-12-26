# Separate qualification campaigns

Use `--disposable` for each campaign. Confine full storage (C01) and
I/O errors (C02) to bounded private fixtures.

Select these independently of the ordinary eleven-host round. Use the installed candidate and a disposable fixture for each method. Record the original committed bytes, requested operation, observed status, recovery method and final bytes.

Use the same verified release package for ordinary storage tests and subsequent full-storage, I/O fault and crash tests on that target. Identify its digest in each campaign result. An administrator-supplied disposable copy must contain that release. Keep the separate campaign result and its own fixture and cleanup records. See [candidate reuse across runs](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs).

Require explicit checks for the fault target, the observed error or exit, and the recovered committed bytes. These checks must execute under the supported interpreter settings. If a script cannot enforce them, it must stop before injecting a fault.

| Campaign | Procedure and acceptance |
| --- | --- |
| Full backing store and I/O faults | Run `tools/qa/cases/test-folder-fault.py` for a full backing store. Run `tools/qa/cases/test-folder-io-error.py` for a native Linux I/O error. Record the operation that failed and verify the committed data after reopen. Record failed worker exits and final cleanup. Exclude DragonFly full-storage workloads. |
| Release signature | Use a disposable signing identity. Verify the signed full inventory and a single downloaded artifact. Alter a copy of the inventory and a copy of an artifact independently and require rejection. On OpenBSD verify that an unenrolled signer is rejected, the enrolled intact package is accepted, and a modified copy fails native verification. |
| macOS Cryptomator mountpoint | On unexpected FSKit detach require plaintext writes to the underlying directory to fail. Verify explicit recovery preserves a replacement and restores permissions only on the verified original. Use C07. |

## Physical Mac Cryptomator fence

Use C07 separately from the [R03 worker loss tests](REGRESSION.md).
Keep all three [Mac permissions](SCOPE.md#protect-the-physical-mac) false.
Only the private APFS fixture is disposable.

```sh
./tools/qa/lurker_test.py campaign --build BUILD_ID --host macos --campaign cryptomator-fence --disposable
```

The installed CLI selects `Contents/Helpers` before `LURKER_BACKEND_DIR`.
See `private_program` in [folder.rs](../../lurker/crates/lurker-core/src/folder.rs).
The wrapper in `tools/qa/cases/test-cryptomator-fence.py` cannot own that JVM.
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
Use the same Build ID as the ordinary round. Run each command separately.
Give the `--disposable` option only for a host that you can use for fault tests.

```sh
./tools/qa/lurker_test.py campaign --build BUILD_ID --host debian --campaign full-storage --disposable
./tools/qa/lurker_test.py campaign --build BUILD_ID --host debian --campaign io-error --disposable
```

Each command checks the assigned package and uses one B05 and B06 cycle.
The worker verifies the installed CLI and the product revision before the fault.
It uses a new fixture for each case. The worker archive supplies the scripts.
The worker does not need a source checkout.

The coordinator stores the plan and reports under `campaigns/<round-id>/` in the site output directory.
Use `./tools/qa/lurker_test.py collect --round <round-id>` to resume collection.
The full report shows each revision under **Campaigns and controls**.
These cases do not change the ordinary QA totals.

## Full backing store

C01 runs create and append for gocryptfs, CryFS and Cryptomator.
The worker mounts a private 16 MiB tmpfs under `/srv/build/lurker/workspace/test/lurker-folder-fault-*`.
It checks for ENOSPC and verifies the committed files and SQLite rows after reopen.
It removes the mount only after a successful result, a closed vault and a matching mount identity.
If the worker cannot verify cleanup, it retains the fixture and records the problem.

## Injected I/O error

C02 runs once for each of the same three backends.
Supply loop devices, the device mapper linear and error targets, and `mkfs.ext4`.
Each case needs 64 MiB for a root-owned image in `/srv/build/lurker/protected/lab/`.
The login worker keeps its mount point, home and temporary files in `workspace/test/`.
The executor saves the observation in `workspace/results/`. A standalone
run drops root privileges before it writes the report.
The script uses root access for the image and runs the vault operations as the login user.
It checks for EIO on the device and at the vault. It restores the original mapping.
It verifies the original file, the SQLite row and a new file after normal reopen.
It records the cleanup of the mount, mapper and loop device.

## SQLite persistence

Run C05 on one disposable host. The test commits a row in WAL mode
with full synchronization. A second connection must read that row.
After close and reopen, check database integrity and the original data.

```sh
./tools/qa/lurker_test.py campaign --build BUILD_ID --host debian --campaign sqlite --disposable
```

C05 uses the following routes.

| Host | Backend |
| --- | --- |
| Linux | gocryptfs |
| FreeBSD | GELI |
| NetBSD | CGD |
| OpenBSD | softraid CRYPTO |
| DragonFly BSD | LUKS1 |

## Release signature console procedure

Install `gpg`, `gpgv` and `gpgconf` on the coordinator.
Select at least two package hosts. The file names must be different.
The first host supplies the file for the single download test.

The checkout QA script does not currently expose a `signatures` subcommand.

The command needs space for two copies of each package and an extra copy of the first package.
It uses a disposable signing key. It checks the complete inventory and the single download.
It changes a copy of the download and a copy of the signed inventory in separate checks.
It verifies the originals again and stops the disposable key agent.
The command saves the logs under `signature-evidence/<run-id>/` and updates the full report.
The OpenBSD native signature check is a separate procedure.

### OpenBSD native package signatures

Assign a disposable OpenBSD host with `signify`, `pkg_sign`, `pkg_add` and `pkg_info`. Run C03 from the coordinator. The worker inspects the supplied package before the native checks.

The checkout QA script does not currently offer `signatures` as a campaign.

The command runs the native package installer in dry-run mode. It verifies refusal before enrollment, acceptance after enrollment, and signature mismatch after one change to a copy. It checks the package database and removes the temporary public key.
