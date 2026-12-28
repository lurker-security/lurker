# Round procedure

Use the [coordinator](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements)
and the [installed product scope](SCOPE.md). `TEST_ROOT` is the coordinator
test directory. The [default](../ENVIRONMENT_SETUP/INVENTORY.md#directory-layout)
is `/srv/build/lurker/workspace/test`.

Keep jobs in `workspace/test/` and host evidence in `workspace/results/`.
On macOS, use `/opt/srv/build/lurker/` as the base. Root owns the private
storage fixtures in `protected/lab/` and the root checks in `protected/tmp/`.
On Linux and macOS, accept the native group on the shared lab directories
and the host lock. Require root ownership. Reject links and write access
for other accounts. Keep the private installation checks separate.
Standalone checks use the same defaults. Keep failed backing files in
their original job directory. Never move an image with an open resource.

Only the standalone Gentoo feature check uses `LURKER_FEATURE_RECEIPTS`.
It selects a new run under `workspace/results/<run>/gentoo/features/`
if the variable is absent. Keep this variable out of package rounds.

Check the final worker environment before installation.
Use the assigned temporary path. Reject build variables in QA. Do not
add directories from Cargo or other build settings to the QA search path.
Require an absolute path for each search directory. Report the name of
a rejected variable and omit its value. Check each command again before
launch. Build uses the same checks with its own toolchain settings.

## Package console

Run this command in Bash from the repository root. Replace `BUILD_ID` with
the ID of the [published release](../BUILD_AND_PACKAGING/packaging/package-interface.md).

```bash
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID
```

The settings in `conf/test-modules.toml` ([example](../../tools/lurker-test-suites/conf/examples/test-modules.toml)) enable only the CLI.
Use `--suite cli` to select it explicitly. B05 and B06 still run.

The command reads `tools/lurker-test-suites/conf/site.toml` and the adjacent
[exclusion file](CASE_SELECTION.md#host-exclusions). Use `--config PATH` for another
site file. Use the 11 assigned hosts. The scripts select the product cases,
run them, restore the installation when safe, collect the host packages
and publish the consolidated report. No operator or model supplies input
to a case. Keep the same release ID for repeats.

Record `qualification_round`. Wait for `qualification_report`. Exit 0 means
PASS, 1 means FAIL and 2 means INCOMPLETE. Exit 64 indicates a command
error. Read the case results and the separate installation operations.
Keep each report private.

## Read the all-host report

Open `TEST_ROOT/rounds/ROUND_ID/reports/REVISION/report/index.html`.
Use the [report instructions](REPORT.md) to copy the complete report.
For a pilot, replace `rounds` with `pilots`. To check a copy and to replay
an archived run, use the corresponding commands below.

```bash
./tools/lurker-test-suites/lurker_test.py verify-report DIRECTORY
./tools/lurker-test-suites/lurker_test.py report --round ROUND_ID --output-root TEST_ROOT/rounds
```

The first command checks a report directory. The second regenerates the
latest snapshot offline and checks the published files. It uses the
original archive and tool version. Specify `--revision NUMBER` to check
another revision. Use `--host HOST` for a host result.

## Test an existing candidate

Use the same package on each host throughout its selected tests. B05 verifies
the [assigned package](PACKAGE_INSTALLATION.md). It checks an existing
installation or installs the assigned files. B06 checks resource release
and restores the initial state. A missing or changed package blocks work
on that host. Never substitute another installation.

## Development runs

Use a pilot to run a group or a list of cases. Each pilot has a new ID.
It cannot replace a result in a full round. Use one host ID or `all`.

For a local package, supply `--build-file TARGET=PATH` once per native
target. Both `pilot` and `all` accept it. The selected targets without a
file use `--build BUILD_ID`. Every round containing manual files is a pilot,
even with all eleven targets. The [command center](COMMAND_CENTER.md#per-host-build-files)
also supports named hosts and multiple hosts with the same target.

```bash
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host all --suite smoke
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host debian --suite cli-file
./tools/lurker-test-suites/lurker_test.py pilot --build BUILD_ID --host freebsd --case V04
./tools/lurker-test-suites/lurker_test.py pilot --host debian --build-file debian=./lurker.deb --case A01
```

Use the [group list](CASE_SELECTION.md) and the [case inventory](../../docs/qa/TEST_CASES.html).
Repeat `--case` for individual procedure IDs or complete keys. Repeat
`--suite` for compatible groups. Use `--suite all` alone for all applicable
product cases. A pilot without a selection uses the smoke suite. The
planner adds dependencies, B05 and B06. It refuses direct selection of
host operations and disabled experimental filesystem tests.

## Stop a round

In a second shell on the coordinator, use the ID from `qualification_round`.
Use the same site file.

```bash
./tools/lurker-test-suites/lurker_test.py abort --round ROUND_ID
```

The command saves the stop request for that round. It stops new launches.
A worker finishes the current case and its cleanup. It skips the remaining
product cases and attempts B06 if it installed or checked the product. It keeps the lock if it cannot
prove that release is safe.

The [observation limits](EVIDENCE.md) apply during an abort. The terminal
guardian can stop its own command at the limit. The coordinator does not
send signals to saved process IDs.

Wait for the partial report. It identifies the stopped round and keeps
completed results and evidence. Use `collect` if a host was unavailable.
Collection keeps the stop request active. Use a new round to run cases again.

## Resume collection

After a coordinator interruption, use the original round ID.

```bash
./tools/lurker-test-suites/lurker_test.py collect --round ROUND_ID
```

The collector checks dispatch and worker records before it continues.
It does not start a second copy of a case. Use `--no-wait` to collect
available results and leave pending work for later collection. Keep
published revisions. Use the same archive for verified late results.

### Retained installations

If a worker retains its lock, keep the saved evidence. Use the following
command only after the worker stops. Use the affected host ID.

```bash
./tools/lurker-test-suites/lurker_test.py recover --round ROUND_ID --host HOST
```

For a failed Mac B05 preparation, require the original completed command,
the same machine lock and no other command or grant. Check that the
preparation process has exited. Verify that the transaction directory,
the protected app input and the app prefix are absent before releasing
the lock. Keep the original installation result.

The recovery command accepts specific recorded failure states. It checks
the original assignment, ownership and native resource records. It stops
if the evidence cannot establish safe cleanup. On success it records the
release under `recovery/HOST/`. It does not change the test verdict.

On the four BSD systems, the executor can release a retained
CLI file vault after a successful open. It checks the grant, command exit,
installed files, image, device chain and mount. It uses the same release
procedure as the active executor. It records the attempt before the normal
close. It verifies the initial storage inventory before it restores the
installation. A second request checks the proof. It cannot repeat a close.
If the mount check fails before file access, the executor checks the
worker exit, the exit of each native child and the saved output. A missing
receipt after file access starts prevents release.

On FreeBSD, OpenBSD and DragonFly BSD, the executor grants one short
VeraCrypt mount path. Verify the parent and the empty mount directory before removal.

For a retained directory mount on FreeBSD or NetBSD, check the original
open command, private directory, backing filesystem, mount and session
processes. Require the same grant and no previous close attempt. Use the
normal directory release procedure. Verify the mount and session removal
before release of the backing filesystem.

On Linux, a create command can fail after the second reply. Keep the
failure. If the client exits with code 1 and the terminal closes, check
the original formatter handle, boot ID, process ID and start time.
Require proof that the formatter exited. An active process, a zombie or
a second process for initialization prevents this release.

On Arch Linux, an INCOMPLETE host result can identify an E09 OpenSSL
decrypt refusal whose observation timed out. Match the original grant,
command, withheld logs and late receipt. Require an on-time refusal,
no prompt, terminal EOF and both original processes gone before restoration.
Check again before releasing the private files. Keep the script error.

For a retained S03 create, match the original grant and terminal records.
Check all three process identities before and after native release.
Require an empty fixture and the original inventory. Do not send a signal
or repeat the create command.

A Linux prompt check has 60 seconds or the time left for the command,
whichever is shorter. If a check fails before the first reply on a vault
reopen, keep the failure. Recovery can interrupt a waiting password
reader only after the CLI and helper exit. Match the previous close,
case grant, original terminal, sudo session, executable and arguments.
Require an idle loop, no mapper and the same reader through a process
descriptor. Verify terminal closure and process exit before release.

The Linux adapter accepts one new `binfmt_misc` mount on the original
systemd automount at `/proc/sys/fs/binfmt_misc`. Require the same parent,
the kernel filesystem and the `nodev`, `noexec` and `nosuid` options.
All other mounts must match. Check each new loop device for zero size
and no backing file, mount, holder or dependent device.

For a retired CLI vault, verify the original grant, the closed state,
the retirement record and the current inventory before restoration.
Do not repeat a completed close or remove an unrelated mount.

For retained V02 CryFS backings on openSUSE NTFS and OpenBSD UFS2,
match the completed cleanup command, grant, protected fixture receipt
and original empty mount directory. Require the session and mounts gone.
Resume only the reference checks and retirement. OpenBSD requires the
original vnode idle. Linux checks the original autoclearing loop.
A remount, reuse or unknown reference keeps the lock and backing image.
Verify the native inventory before restoration.

For Linux R02, check the original Btrfs backing and the private session.
Use the runtime directory that the CLI selected. Match both process IDs,
the mount record and both directory identities before normal close.

For Linux R03, use the same directory grant for a failed start and for a
completed test. Keep the first failure. Before removing the private files,
verify the original directory, command exits and storage inventory.
Require the mount and session to be absent.

On OpenBSD V05, a second file name can refer to the same VeraCrypt image.
If the terminal reports a protocol error, wait for both processes to exit.
Match the refusal receipt and both names to the original private file.
Verify the session, both mounts, the vnode and the UFS2 filesystem ID.
Use the installed CLI to close the image. Keep the original failure.
For a late OpenBSD V07 refusal, verify the terminal exit, original
destination, timestamps, bytes, file lock and storage inventory.

OpenBSD can omit the start time of a zombie process. Accept the short
row only for state `Z`. After a failed read-only package check, verify
the worker exit and each completed query before restoration. Check the
installed files and all active references again. Keep the failed record.

FreeBSD can load two GEOM classes on the first GELI ZFS file test or
the first directory test with a ZFS backing.
Accept the new `ZFS::ZVOL` and `ZFS::VDEV` classes only as an empty pair.
Require no references to either class and no other change to mounts or
providers. Keep the existing rule for an empty ELI class. If the recorded
release failed only this check, compare the original retirement record
and the final native inventory with the current values. Restore the
installation only if both match. Do not repeat a file operation.

On FreeBSD, a CryFS mount can become unreadable after the first open.
Verify the original backing file, filesystem, session and mount. Check that the backend
and supervisor have exited. Use the installed CLI to close the original
source as the test user. If the session or mount remains, keep the lock.

For FreeBSD V09, the CryFS metadata check opens its own read-only mount.
It has no CLI session. Use the native mount table to check for a mount.
If this command fails, verify both process exits, the original backing
and the exact read-only mount for the test login. After a timeout,
require the exit status from the supervisor and a closed terminal.
Use normal unmount. Require an empty private directory after close.

If the first FreeBSD Cryptomator open fails before the CLI saves the
mount identity, match the managed session, source and native FUSE mount.
Use the installed CLI to close that source. Require the same directory
after close. Keep the failure. Retain the lock if a check fails.

On NetBSD, a FUSE driver can exit before the executor closes a CGD file
vault. Keep the case failure. If the mount is absent, verify the original
empty mount point, image, sidecar, CGD mapping and vnode. Reject a mount
of the same filesystem at another path. Only then use the normal CLI
close. Check the release of both devices before the next case.

On FreeBSD, verify the compiled mount observer before the first grant.
Check its identity again for each observation. If the first mount succeeds
but the observation fails, keep the failure. Recovery must match the
recorded command, the original backing and the private grant. The session
name must match the CLI process and the command time interval. Use a new
observer to verify the mount. Check the same session and both processes
again before the normal close. A changed record prevents release.

FreeBSD can also keep a Cryptomator session after a failed start without
a mount. Verify the original command, source and mount directory.
If the managed process is active, use the normal CLI close once.
If both processes have exited, verify the failed backend result and
the session name against the original CLI process. Require a refused
connection to the private control socket. Check the three private records
and the socket again before removal. A different file, an active process
or a mount prevents removal. Keep the failed result. Verify the backing
filesystem and the final storage inventory before release.

For a FreeBSD R03 Cryptomator crash, match the saved interruption,
failed close, mount, private journal and boot. Require the worker and
monitor absent, the ready record, signal 9 and no close acknowledgement.
Use the login account and the cached mount table. Only a unique writable
FUSE entry matching source, mountpoint, owner and filesystem ID permits
an ordinary unmount by that ID. Verify its absence before opening the
mount directory. Require the original empty directory before removing
the journal or releasing the UFS2 backing. Keep the crash verdict.

For a timed-out Mac V01 Apple ZFS create before pool identification,
match the staged image inode, original process records, private registry
and sole unmounted 512 MiB attachment. The old guardian recorded no
privileged child identities. Wait for sudo, zpool and diskutil to exit.
Never signal them by name. Require an empty pool inventory, four absent
labels, the original mount table and no device references before ordinary
detach. A partial pool or any ambiguous observation retains the image
and lock. Verify the original inventory and references again before
retiring the journal and restoring the package.

For Mac R03, wait for FSKit to remove the test mount. Verify the recorded
directory method and session, the private CLI and the original APFS image.
Confirm that the worker has exited. Only the original Cryptomator monitor
can remain to restore access to the directory. Verify its native token,
command, private session, fence and worker exit record before normal close.
Check that the monitor exited and the original directory is empty and private.
Keep the original failure. Release the test image after the CLI removes its session.

For DragonFly BSD A02, keep a timed-out link refusal in the report.
The recovery command waits for evidence that the CLI and terminal guardian
have exited. It checks the saved file identity, link and original bytes.
The package manager checks live references before it restores the installation.

For OpenBSD V01, the session status for the test image must identify
the requested mount. Keep the failure if the CLI reports the VeraCrypt
auxiliary mount instead.
Verify the file, engine, private session, vnode and both native mounts
before normal close. Require the original inventory before release.

For NetBSD V05, check that the last CLI close succeeded. If the resource
check failed, verify the original journal before the script checks for
references again. Keep the first failure. Do not repeat the CLI close.

For a stopped worker from an earlier boot, collect its saved case records
first. The recovery command checks the original lock, package transaction
and resource records. A change of boot ID alone does not permit cleanup.
Keep the lock and records if a check fails.
Do not remove a lock, change a running job or retry a product step by hand.

## Automatic cleanup

Keep the original package available during execution and unresolved
recovery. After recovery, the coordinator checks the release records
against the round, host, transaction and original bundle. When all hosts
have released the package, it removes only this round's package claim.
The original report keeps the cleanup result. The coordinator retains the verified host
bundle for offline replay. The site setting `keep_test_rounds` limits
completed full rounds. It counts all revisions of a round once. The
coordinator protects pending rounds, retained resources and the baseline.
The limit excludes pilots. Copy a report before its round expires.

## Run the native acceptance sequence

Run `./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID` from the repository
root. Use `./tools/lurker-test-suites/lurker_test.py verify-report REPORT_DIRECTORY` to
check the published report. See [acceptance](ACCEPTANCE.md).

## Compare three complete rounds

Use this optional offline command for three full runs with the same inputs.

```bash
./tools/lurker-test-suites/lurker_test.py compare TEST_ROOT/rounds/ID_1 TEST_ROOT/rounds/ID_2 TEST_ROOT/rounds/ID_3
```

The comparison lists changed inputs, missing evidence and differences in
steps, outcomes and cleanup. Check `command_audit` for each host. The
audit uses the recorded command arguments. It does not trace child programs.
Keep the original reports. A failure on all three runs is still a failure.

## Plan and dispatch

Use this sequence for all package QA selections.

1. Identify the suite revision. Verify each package. Save its source, size and digest.
2. Freeze the inventory, recipes, fixtures and expected case list.
3. Write the round manifest locally before the first SSH connection.
4. Check the assigned identity and worker interpreter. Acquire the host lock.
5. Check the current tools, permissions and capacity needed for testing and installation.
6. Transfer the suite and test inputs, including any manual package for that host. Verify their digests and the local package digest.
7. Save the observations. Do not install, upgrade or repair prerequisites.
8. Verify the existing installation or install the supplied package. Keep the same package for recovery.

Probe native identities in a read-only first pass. Check for duplicate identities before installation on the reachable hosts.
Check each late identity against the saved inventory before dispatch.
If a required tool is missing, record it and block the affected work. Leave prerequisite installation to the administrator.
Never access a product checkout or fetch a product revision during a QA round.
Use one host lock across accounts, aliases and coordinator restarts.
Bind the lock to the round, host identity, worker instance, and boot identity.
A live or uncertain owner blocks a new job.

## Host sequence

The coordinator runs the hosts in parallel. One Test Executor controls
each host. It keeps the host lock, installation and reports for the round.
It checks the case order, exclusions and prerequisites before it starts
a child process. Each child runs one CLI case.

The child gets the action inputs and ordered step names. The executor
keeps the comparison rules. The child sends each observation to the
executor over a private socket. The executor checks it against the next
rule in the saved recipe. It returns only the step status.
It saves the first failure and allows cleanup. It writes one receipt for
the case. The receipt shows the test result and the cleanup result.
If an adapter must keep a native handle open, the executor keeps that
handle. It sends the command inputs to the same child for each step.
The child returns the command result. The executor keeps credentials
out of the receipt.

For a Linux or BSD [directory interruption case](REGRESSION.md#r03-folder-worker-recovery),
the executor records the session and both processes at the first mount.
It checks them again before it stops the selected worker. It records the
exit for that mount only. A later mount requires a new observation.
If the child stops before close, the executor checks the original session
before it issues a cleanup command. It never repeats a recorded close.

Run A02 with empty or populated session lists. Check the text table and
JSON rows in memory. Only the check results enter the report. Use a
missing target in the private case directory for the status check.
The CLI can remove stale entries during normal session listing.
For V04 and V07 on BSD, check only the exact test source before and
after refusal. An unrelated record with the same file name is harmless.
For BSD vault checks, use `session status` with the assigned source.
On Linux, check userspace sessions against the source path, the original
device and inode, or the assigned mount point.

Use the login account's `~/.lurker/run/` and `~/.lurker/session/` on
every system. Cases keep a
private process `HOME` for their other inputs. The executor only observes
the app directories. It never creates them or changes their permissions.
The privileged runtime ends in `lurker-run/0/` under `/run` on Linux,
`/var/run` on BSD and `/private/var/run` on macOS.

The executor saves each grant in `resources.json` in the private case
directory. It binds the grant to the host, plan, recipe and directory
identity. Each record includes the round ID, case start time, last
change, execution deadline, boot ID, executor PID and process start
signature. The executor records each private directory before use.
It checks the original device, inode, owner and mode before removal.
An incomplete command record or a changed identity prevents removal. After release,
the executor accepts only an absent path. A directory that returns with
the same inode has no grant.

The executor records each assigned source, mount point and method in
the `sessions` list before open. This includes both images in L06 and
both mount points in L02. It records the matching login session and
native mount ID when available. A helper that opens and closes a volume
in one command can show only the grant and release. The executor marks
each session as released only after cleanup. An
entry in the login user's session list cannot authorize close or removal.
Use the original grant and native observations for these operations.

The build host keeps the resource records. If an earlier QA round or
pilot holds the machine lock, startup checks that job once. When several
hosts need the same old report lock, the coordinator checks them in turn.
A free lock needs no search. Setup and Build locks stay in place.
The worker and its case process hold the same file lock.
A live process or an uncertain owner prevents automatic release. The deadline marks
expired work for review. Time alone never permits removal.

If the worker stopped during a private file case, the executor checks
the earlier receipts, the grant and the command exits. It releases only
the granted files. It runs the B06 checks in the old job's `recovery/`
directory and verifies temporary file removal before it releases the
machine lock. The original report stays unchanged. The coordinator
keeps the release result in `launch/HOST/recovery.json`.

For a published failure, the coordinator uses the same native procedure
as `./tools/lurker-test-suites/lurker_test.py recover`. A local worker leaves these cases for the
coordinator. Keep the lock if the original tools lack startup recovery,
if native evidence is missing or if the procedure cannot confirm release.

If a case retains a grant, the executor includes its digest in the evidence.
After an interruption, collection records the digest of the stopped case.
Recovery checks the original host, lock and native release before it uses
the original tools to remove private files. It checks the saved grant and
the case directory again. A second call checks the release record. A new
directory at a released path prevents a second removal.

| Resource | Owner and release check |
| --- | --- |
| Host lock and installed package | The executor checks the original host and transaction before B06. It releases the lock after it verifies restoration and publishes the host package. |
| Home, temporary files, test inputs and key files | The executor grants private directories. It checks the directory identities and open sockets before removal. |
| Commands and terminals | The case process runs the command. The executor checks the command record, child exit and terminal closure. A workload receipt must match its original claim. |
| Agent and session processes | The executor checks the process identity and the session source and destination. The adapter verifies exit before release. |
| File images, mounts and mappings | The adapter records the initial inventory and native identities. The executor requires the original source and mount before close. It checks release before it retires the backing. |
| Report files | The executor writes the host report outside case work. The coordinator verifies the package and keeps each host in a separate directory. |

If a directory backing remains, the executor checks the original source,
mount point, session process IDs, command exits and native inventory.
It permits separate file and syntax cases only if both session processes
have exited, the mount is absent and the original backing is unchanged.
It records `protected-storage` for conflicting cases. An unknown owner
stops new cases on that host. Keep the host lock until release is verified.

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

## Recovery after site changes

Use a valid current site file. Its output root must point to the archive
for the original round or operation. Collection does not require the site
file to have the same digest as at launch. For example, changing the Fedora
SSH alias does not prevent collection of a Debian result.

Use the verified plan, assignments, paths, requests and evidence from the
original round. Use the current SSH alias to reconnect. Verify the recorded
machine and account before continuing. A changed alias cannot start work on
a host whose identity the coordinator has never recorded for this round.
Keep the original lock and boot checks. Collect existing results only for old assignments that grant disk access or a host restart.

## Failure and interruption

Give every recipe an argv list, expected exit, assertions, deadline, log destination, and dependency list.
Use a fixed locale and UTC. Keep the real OS clock and secure random generator for product operations.
Never put generated secrets in argv, logs, or the report.
Use private pipes or the tested terminal prompt for credentials.

Commit the job identity on the host before launch. Use one launch token per host and round.
On reconnect, read the persisted token and worker state before any dispatch decision.
Follow the [adaptive polling rules](ROUND.md#adaptive-ssh-polling). Keep the last observed case state while SSH is unavailable.
Each worker writes a receipt on its host when a case finishes. During normal polling, the coordinator prints the last reported case, count and time and saves them in `launch/HOST/progress.json`.
A pending snapshot can show RUNNING for that case. Only verified evidence can establish a completed result. If a worker dies before it publishes the bundle, local receipts may be absent from the central report. Apply the [case statuses](REPORT.md#classify-each-planned-key).
If the coordinator exits, use `collect` with the same round ID.
Collect terminal receipts without rerunning tests. Preserve the first failed observation.
Use a new round ID for a new test attempt.

For a timeout during storage I/O, stop observation at the deadline.
Keep the lock, process identity, fixture, and native resource state.
Do not force an unmount, detach a provider, or reboot to obtain a terminal result.
Stop dependent cases. Continue work on independent hosts.
At the fixed collection deadline, publish all planned hosts. Preserve each verified outcome and each known prerequisite block.
Mark each unresolved selected key ERROR and identify the cause. A temporary disconnect alone does not change the result.
A later collection can publish a new report revision from the same round.

## Adaptive SSH polling

Use this policy for qualification rounds and pilots. Each detached worker runs its tests and saves results and logs locally.
The worker can continue the tests without an SSH connection.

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
   same package and plan. Recover a pending transfer from a
   completed worker even when another host is unavailable.
