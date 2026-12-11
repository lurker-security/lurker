# Separate qualification campaigns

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
| macOS Cryptomator mountpoint | On unexpected FSKit detach require plaintext writes to the underlying directory to fail. Verify explicit recovery preserves a replacement and restores permissions only on the verified original. Use `scripts/test-cryptomator-fence.py`. |

## Full backing store

On a disposable Linux guest, install the verified candidate. For each case, create a new `/tmp/lurker-folder-fault-*` directory that belongs to the login user and has mode `0700`. Mount a separate empty tmpfs of at most 16 MiB at `backing` in that directory. Give its root the same owner and mode. Set `binary`, `commit`, and `fixture` to the installed CLI, its full source revision, and the assigned directory. Select the backend and fault for this run.

```sh
python3 scripts/test-folder-fault.py "$binary" "$fixture" \
  --commit "$commit" --type "$backend" --fault "$fault" --runtime-tests
```

Read `result.json` under the fixture directory. Keep the result and the backing files until you verify that the original vault closed. Remove the private tmpfs only after you verify that it has no active vault mount.

Campaign `debian-full-backing.7rPwpu` used product `782f51a6` and the installed DEB from pilot `pilot-20261210T160136Z-03e36715`. All six create and append cases passed across gocryptfs, CryFS, and Cryptomator. Each reported `ENOSPC` and preserved both the original and resumed commits. All three append cases preserved the original file prefix after reopen. CryFS accepted the append bytes, reported `ENOSPC` at `fsync`, and reported an unsuccessful close while full. The test recorded the backend exit evidence and verified a subsequent clean close. All native mounts closed. The original package inventory was restored and the host lock was released.

## Injected I/O error

Use a disposable Linux guest with loop devices, the device mapper `linear` and `error` targets, and `mkfs.ext4`. Install the verified candidate before this test. Supply its installed CLI, full source revision, a login account, and one of `gocryptfs`, `cryfs`, or `cryptomator`. Run the script with root access. It runs vault operations and payload writes as the login account.

```sh
sudo -n python3 scripts/test-folder-io-error.py --disposable --login "$login" \
  --binary "$binary" --commit "$commit" --backend "$backend"
```

The command uses its own 64 MiB image. It creates a vault on an ext4 mount and commits a file and a SQLite row. It directs I/O errors to that image, observes the application error, and restores the original mapping. It closes and reopens normally. It checks the original file and SQLite row and verifies a new file after another reopen. Read `result.json` in the directory that the command prints.

Stock Debian campaigns `debian-folder-io-error-repeat.UDnfjB` and `debian-folder-io-error-exact-repeat.qFRq2B` used suite script `4eba77fd` and product `782f51a6`. Each engine returned `EIO` while opening a new file. Both runs recovered the same file hashes and the original SQLite row. The three result files matched byte for byte between the runs. Both runs released their mounts, mappers, loops, and host lock. The operator restored the original package inventory.

## Browser profile

For the gocryptfs route on Linux, run this command as the login user on a disposable guest. Use a verified installed CLI, its full source revision, and the path to the installed Firefox executable. Set `root` to an existing private directory for the test fixture and result.

```sh
python3 scripts/test-backends.py --binary "$binary" --commit "$commit" \
  --backend gocryptfs --root "$root" --firefox "$firefox"
```

Campaign `debian-browser-profile.u9cTT2` ran Firefox ESR 153.9.0 on stock Debian with the installed DEB for product `782f51a6`. All 14 cases passed. The first browser process stored the test value. After a normal vault close and reopen, the second process returned the same value. The final native mount check found no fixture mounts. The lab operator removed the temporary Firefox packages and restored the initial package inventory. The host released its lock.

## Abrupt power loss

Campaign `freebsd-abrupt-poweroff.ygA6WH` used an isolated FreeBSD 15.1 guest copy and the staged artifact for product `ff6bfb9f` from pilot `pilot-20261210T145126Z-8385d079`. The worker committed a file and one SQLite row inside a GELI vault. It confirmed file and directory syncs and kept SQLite open. The lab operator cut power to that copy and verified a different boot time after restart. Normal reopen recovered the expected file hash and SQLite row hash. SQLite integrity was `ok`. The uncommitted row was absent. The vault closed normally. The original guest stayed online with the same definition and disk. The lab operator shut down the copy and removed its isolated network after the checks. The copy and the recorded evidence remain available for review.

## Release signature console procedure

Supply at least two original release artifacts with different file names. Select the file name for the single-download check. Set the output path to a new directory on a filesystem that can hold the input copies and one extra copy of the selected artifact. Provide Python, `gpg`, `gpgv`, and `gpgconf`.

```sh
python3 scripts/test-release-signatures.py --output "$output" \
  --artifact "$(basename "$package")" "$package" "$source_archive"
```

The command creates and removes a disposable signing key. It verifies the full inventory and the single download. It changes the download and the inventory in separate checks. It verifies the original signed files again. Read `result.json` and the command logs in the output directory.

Campaign `release-signature-console.YU4TR8` passed with the native FreeBSD package from pilot `pilot-20261210T140613Z-46cc5ca4` and the source archive for product `ff6bfb9f`. The package hash matched the pilot's install receipt. Full verification, single-download verification, and final verification returned zero. The altered artifact failed its checksum check. The altered inventory failed its signature check.

### OpenBSD native package signatures

Use a disposable OpenBSD guest with the build dependencies installed. Supply the verified native package and a new output directory. Run the command as root on that guest.

```sh
python3 scripts/test-openbsd-package-signatures.py --disposable --output "$output" "$package"
```

The command runs the native package installer in dry-run mode. It verifies refusal before enrollment, acceptance after enrollment, and signature mismatch after one change to a copy. It checks the package database and removes the temporary public key.

Campaign `openbsd-package-signature-console.73nt42` passed on stock OpenBSD 8.0 with a synthetic native package. The intact package was accepted after enrollment. Native `signify` reported a signature mismatch for the changed copy. The package database stayed the same, and the temporary public key was removed. Acceptance for the Lurker package remains open until the native package build passes.

## OpenBSD RAID1C descriptor recovery

Run this test as root on a disposable OpenBSD guest. Set `binary` to the verified CLI and `commit` to its full source revision. Set `root` to the assigned test directory under `/tmp`.

```sh
python3 scripts/test-openbsd-raid1c.py --descriptor-recovery \
  --binary "$binary" --commit "$commit" --root "$root"
```

The command writes and closes a new mirror. With its descriptor held aside, Auto must refuse. Explicit membership must open both original members and recover the file and SQLite data. The command closes the array and restores the original descriptor. It opens the array with Auto and reads the data again. Read the result path that the command prints.

Control `openbsd-raid1c-descriptor-repeat.5AjFxY` passed all ten steps on stock OpenBSD 8.0 with the archived debug CLI from product `829a66f6`. Both member devices were online during the explicit reopen. The native mount and device state returned to its initial state. The current installed-package result remains open.
