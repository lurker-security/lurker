# Test suite scope and complexity audit

13 December 2026 · Suite checkout `5e5e9f72` · Product history `f96e815c`

**Recommendation — Keep the compatibility matrix. Simplify the work that an
operator must do to start a test and obtain a trustworthy result.**

Lurker integrates encryption engines and operating system facilities. Test
whether a user can create storage, open it, use it, close it and recover the
same data. Filesystem drivers, libraries and required patches are host
prerequisites. The product suite does not need to certify a filesystem or
retest the internal implementation of an encryption algorithm.

This audit covers the tracked catalog, scheduler, worker code, standalone
scripts and existing execution records. It did not run the tests or verify
every assertion. The changes below are recommendations. The
[unattended workflow audit](UNATTENDED_TEST_SUITES.md) records how agents
intervened in the previous qualification.

## What to cut first

| Priority | Current cost or failure | Recommended change |
|---|---|---|
| 1 | A correctly prepared host cannot enter a test run without a previous Setup Apply record. | Check the host directly. Accept an independently prepared host when its required capabilities and tool versions are verified. Keep installation and repair in Environment Setup. |
| 2 | On Arch Linux an unrelated package change can block a fresh build and all dependent cases. | Keep the complete inventory for diagnosis. Block work only when a required dependency, supported combination, identity or safety check fails. |
| 3 | A worker can leave resources behind during a deliberate failure before the basic vault tests run. | Run normal use and functional regression first on each host. Schedule deliberate failures, recovery and authorized reboots last. |
| 4 | The previous qualification needed agent-selected follow-ups, private comparison scripts and hand-written report inputs. | Use one declared selection and the existing coordinator. Let each script return its own observations. Calculate statuses and comparisons in tracked code. |
| 5 | Combining unrelated attempts can hide a real verdict behind a rejected launch. | Default to one run and its evidence. Show retries and earlier failures separately. Keep historical comparisons optional. |

Keep clean OS installation checks separate from product testing. They can
verify that Environment Setup works on a stock host.
The ordinary test runner does not reinstall the OS. A fresh build means a
new package built from the selected source revision on a prepared host.
It does not require a new host, an OS image or a virtual machine.

Keep [pilot selections](../TEST_SUITES/ROUND.md) available for development
and targeted retries. An operator should never have to assemble a sequence
of pilots to complete a standard run. Reuse the existing coordinator, case
IDs and report templates. Keep host locks, device identity checks, package
verification and cleanup checks. Removing those safeguards could let a test
modify the wrong device or attribute a result to the wrong build.

## Host readiness

`lurker-env inspect` examines installed packages and bootstrap tools.
`verify` checks the host against an earlier setup record. The
[test handoff](../../tools/lurker-lab/src/lurker_lab/suites/handoff.py)
accepts only an Apply record. The
[native checks](../../tools/lurker-lab/src/lurker_lab/suites/native_inputs.py)
compare package and tool state more strictly for a fresh build than for a
saved package. A successful version command alone does not establish that
a required patch, driver or library interface is present.

Reuse the existing [capability checks](../../tools/lurker-lab/src/lurker_lab/environment/probes.py).
Check the actual compiler, SDK, library, driver, patch, permissions, graphical
session and available space required by each operation. Keep records of the
observed versions and paths. A missing HAMMER2 driver should block its
dependent cases while other filesystems continue. A genuine capacity
shortage must stop the affected work and identify the path and space needed.
The administrator manages disks, hosts and external power controls.

## What the catalog covers

The [qualification catalog](../../tools/lurker-lab/src/lurker_lab/suites/catalog.py)
and [case inventory](../TEST_SUITES/TEST_CASES.html) agreed on all 1,960
registered keys. A procedure has one ID. A variant binds it to a host and
specific inputs such as an engine, filesystem, source, privilege or credential.
Registration means a recipe and a handler exist. Some handlers only record
a policy block.

| Cohort | IDs | Procedures | Variants |
|---|---|---:|---:|
| Common build and packaging | B01–B06 | 6 | 66 |
| Common CLI, helper and desktop | S01–S08 | 8 | 88 |
| Common individual file encryption | E01–E11 | 11 | 176 |
| Common vault and storage | V01–V10 | 10 | 1,302 |
| Common application and recovery | R01–R08 | 8 | 138 |
| Linux family | L01–L08 | 8 | 114 |
| Distribution-specific | D01–D06 | 6 | 6 |
| FreeBSD | F01–F06 | 6 | 17 |
| NetBSD | N01–N06 | 6 | 6 |
| OpenBSD | O01–O05 | 5 | 8 |
| DragonFly BSD | Y01–Y08 | 8 | 22 |
| macOS | M01–M06 | 6 | 17 |
| **Total** | | **88** | **1,960** |

Of the 43 common procedures, 38 have entries on all eleven hosts. V03 applies
to selected readers, V10 and R04–R05 exclude macOS, and R08 requires a
keyfile-capable disk backend. On each Linux distribution, 221 of 222 keys
match across all six distributions when the host field is removed.
The remaining key checks that distribution's package and native integration.

Keep one central definition for each shared procedure. Group the shared BSD
mount, payload, credential and recovery checks in the inventory. Retain
native checks for GELI, CGD, softraid, HAMMER2 and other distinct behavior.
There is no need to copy the same procedure into four BSD suites.

### Why the storage matrix is large

| Cases | Variants | What each result establishes |
|---|---:|---|
| V01 | 511 | Creation and use of an encrypted file container or assigned device with a selected inner filesystem |
| V02 | 251 | Use of an encrypted directory on a plain backing filesystem |
| V03 | 4 | Read access to an existing volume, including refusal of writes |
| V04–V07 | 260 | Wrong credentials, duplicate open, busy close and destination protection, 65 variants each |
| V08 | 11 | Invalid storage options |
| V09 | 212 | Encryption configuration, credentials and metadata |
| V10 | 53 | Persistence across an authorized orderly reboot |

For example, Linux V01 covers three encryption methods on ten filesystems
with two source types. Six login-user VeraCrypt routes bring the total to
66 per distribution. Each combination can use a different driver or
privilege path. A successful LUKS2/ext4 test cannot establish that
VeraCrypt/XFS works.

Keep the [native lifecycle](../TEST_SUITES/STORAGE.md). Verify the mount
source, caller access, file operations, synchronization, normal close,
reopen, append and final hashes. Keep reader-only results separate from
writable support. Use representative routes for rejection and fault tests
unless a specific risk depends on the filesystem. Avoid multiplying every
fault by every combination in the [encryption matrix](../TEST_SUITES/ENCRYPTION.md).

## Execution order and recovery

The [scheduler](../../tools/lurker-lab/src/lurker_lab/suites/execution_order.py)
respects dependencies and defers reboots. It places 1,883 variants in the
same exercise phase. On Linux, E10 truncated input and R03 worker loss can
run before S03 and S04 normal vault use or V01 disk creation. The
[worker](../../tools/lurker-lab/src/lurker_lab/suites/worker.py) can then
block later cases if an earlier case retained resources.

Use the existing scheduler and dependency rules. Apply this order per host
so an independent host can continue without waiting for the slowest build.

1. Verify readiness. Build one release or verify the saved package. Reuse
   that package for every applicable case, repeat and recovery operation.
2. Exercise normal CLI, helper, desktop and individual file operations.
3. Run ordinary vault and filesystem cases. Test files before assigned
   devices. Verify SQLite transactions, preferences and CLI/desktop handoff.
4. Exercise rejection, busy resources, worker loss, timeouts and recovery.
   Review mixed procedures where a failure step currently precedes a normal
   operation. Preserve every required assertion.
5. Run authorized reboot tests and separately selected fault campaigns on
   their assigned fixtures. Verify cleanup and collect the evidence even
   when a case fails.

### Existing fault coverage

| Scenario | Existing implementation and limits |
|---|---|
| Full filesystem inside an encrypted disk | [test-backends.py](../../scripts/test-backends.py) has a bounded `--full-storage` workload. It verifies ENOSPC, SQLite behavior, resumed writes and persisted data. [OpenBSD RAID1C](../../scripts/test-openbsd-raid1c.py) also exposes it. Exclude macOS and [DragonFly BSD](../TEST_SUITES/platforms/DRAGONFLYBSD.md). |
| Full backing store for an encrypted directory | [test-folder-fault.py](../../scripts/test-folder-fault.py) exercises gocryptfs, CryFS and Cryptomator on Linux. |
| Injected I/O error | [test-folder-io-error.py](../../scripts/test-folder-io-error.py) checks EIO and subsequent recovery for the three Linux directory engines. |
| Worker and mount failure | R03, DragonFly Y06 and the [Cryptomator mountpoint check](../../scripts/test-cryptomator-fence.py) cover distinct failures. |
| Orderly restart | V10, F06, N06 and Y07 require an explicitly assigned disposable reboot target. |
| Abrupt power loss | [test-vm-powerloss.py](../../scripts/test-vm-powerloss.py) assumes a particular KVM lab. Keep that infrastructure outside the generic SSH workflow. Require an authorized external event or record a block. |

Retain the separate [campaigns](../TEST_SUITES/CAMPAIGNS.md) for Firefox,
release signatures and OpenBSD RAID1C descriptor recovery. Integrate their
results through the same collection procedure. A script's presence alone
does not establish execution or coverage on every host.

## What the existing evidence establishes

These are historical counts for product `f96e815c`. The ten Linux and BSD
hosts used 18 suite revisions across multiple attempts. Count each key once
if any attempt recorded PASS or FAIL. A failure can include a script error.
The counts cannot establish a single run verdict or repeatability.

| Host | Registered | Had PASS or FAIL | Only BLOCKED |
|---|---:|---:|---:|
| Arch Linux | 222 | 222 | 0 |
| Debian | 222 | 213 | 9 |
| Fedora | 222 | 213 | 9 |
| Gentoo | 222 | 185 | 37 |
| openSUSE Leap | 222 | 213 | 9 |
| Ubuntu | 222 | 222 | 0 |
| FreeBSD | 168 | 164 | 4 |
| NetBSD | 78 | 78 | 0 |
| OpenBSD | 106 | 106 | 0 |
| DragonFly BSD | 145 | 141 | 4 |
| **Linux and BSD** | **1,829** | **1,757** | **72** |

Among the 1,757 keys with a verdict, 1,573 had passes and no failures,
165 had failures and no passes, and 19 had both. Keep the differing outcomes
visible. They warrant comparison under identical conditions before attributing
the difference to Lurker.

The remaining 131 keys belong to macOS. All 22 macOS evidence bundles for
this product came from a VM. **No physical Mac result was established for
this revision.** Forty Mac variants deliberately stop under the existing
positive-only policy. Full S05 also lacks an approved
[startup text reference](../TEST_SUITES/recipes/macos-startup-text.json). The two optional
physical USB variants are outside the 1,960 keys and remain deferred with OCR.

## Completion criterion

Use one operator command on the eleven assigned, prepared hosts. The scripts
must select cases, verify package identity, execute, collect evidence and
produce an offline report with links to the available logs. Keep automation
errors, product failures and missing prerequisites distinct. A failure is a
valid outcome. Preserve it without changing the assertion or retrying until
it passes. Require no agent intervention between launch and the final exit.
