# Lurker test suites

Start with the [Test Suites scope](SCOPE.md). Verify the prerequisites on
prepared hosts. Environment provisioning and repair are separate work.
The runner checks each host directly. It does not read an installer receipt.

Open the [HTML test case inventory](TEST_CASES.html) to search procedures by host, inspect each variant’s checks, and find planned cases and separate campaigns.

Open `OUTPUT_ROOT/full-report/index.html` for the [all-host report](ROUND.md#read-the-all-host-report). The coordinator updates it after collection. Before the first run, use `lurker-test full-report --destination ./preview` and open `preview/index.html`. The same template shows every case in both reports.

To test an existing release, pass its verified package manifest to `lurker-test pilot --candidate-manifest`. Use the same package for ordinary vault use, fault and recovery tests, and later retries. Use fresh fixtures for independent cases. Each run gives new case results and does zero Lurker builds. See the [operator procedure](ROUND.md#test-an-existing-candidate) and [native acceptance plan](IMPLEMENTATION_PLAN.md#native-acceptance-for-reuse).

For full build qualification, each of the eleven SSH hosts makes one native package from the selected commit and runs its applicable cases against that installation. The coordinator collects verified host results and publishes one HTML report with summary and detail views.

This directory specifies the full test runner. The case definitions, expected results and report rules are fixed.
The runner uses no LLM or AI agent for preflight, execution, analysis or reporting.
Random test credentials and native encryption randomness are permitted. Compare operations, identities and restored bytes.

## Using the specifications

Use [existing SSH jobs](REMOTE.md) for workspace and reviewed native recipes. The [round procedure](ROUND.md) defines the full qualification coordinator interface. Each submitted build targets all eleven hosts. A full passing qualification requires verified installed-product results for every applicable case. The two report views summarize the round and its individual assertions.

The basic fresh-build pilot selects B01–B06, S01, and E01 for Arch Linux, Debian, Ubuntu, Fedora,
openSUSE, Gentoo, FreeBSD, NetBSD, OpenBSD, DragonFly BSD, and macOS. The case counts below include those build and package checks. For product-only runs, use the same suite names with `--candidate-manifest`. The Mac integration recipes use happy paths only.
See [native build and installation cases](BUILD.md) for the package and lifecycle controls.

Select `lurker-test pilot --suite file` to add E02–E11 to the same build, install, cleanup, and report sequence.
The selection contains 23 cases per host, including separate backend variants for E09–E11.
The physical Mac permits happy paths only; E10 and E11 remain planned and blocked by that policy.
See [development runs](ROUND.md#development-runs) for the complete console command and exit codes.

Select `lurker-test pilot --suite frontend` for the original eight cases plus S02, S05, S08, and Linux and BSD S06 and S07.
This selection has thirteen cases per host. The Mac count includes the S07 policy block.
S05 checks window identity, the software renderer, and normal close. Full S05 also checks the two readable startup lines.
The Mac case requires an active graphical login and Accessibility approval.
Select `--suite macos-startup --case S05` for the full Mac case. It requires a reviewed text reference and native graphical approvals. See [the desktop window contract](DESKTOP_WINDOW.md).
Linux and BSD S07 check unequal password confirmation, disabled submission, normal cancellation, and absence of another helper execution.
The shared Mac policy blocks S07 before the desktop starts. See [the mismatch contract](DESKTOP_CREATE_MISMATCH.md).
Linux and BSD S06 check create, three desktop unlock/use/lock cycles, mounted payloads, helper executions, and native release.
See the [X11 desktop storage contract](DESKTOP_STORAGE.md) and the [macOS desktop procedure](platforms/MACOS.md#desktop-lifecycle-and-cli-handoff).
S08 checks a private 32-byte keyfile, passphrase format, and preservation of an existing keyfile on VMs.
The capture keeps generated secret values out of logs and reports. The Mac recipe uses happy paths only.

Select `lurker-test pilot --suite storage` on any assigned host for the original eight cases plus S03 and S04.
S03 runs the installed CLI through create, three opens, mounted payload checks, and ordinary closes.
S04 runs the same lifecycle through private installed-helper JSON requests.
Both cases verify the native source chain and final release.
See [the installed storage contract](STORAGE_FRONTENDS.md). Native acceptance requires an installed-product receipt.

Select `lurker-test pilot --suite policy` on a Linux host for the original eight cases plus five L08 refusals.
Verify APFS, UFS2, HAMMER2, and ZFS file requests separately. Verify a forced login-user device request on a fresh owned loop.
This selection gives no physical-device qualification credit.

To build fresh packages and run the combined selection on all eleven hosts, use `lurker-test pilot --host all --suite implemented` with the site, repository, and commit options.
The fresh plan has 35 cases per Linux host, 31 on NetBSD, 30 on each other BSD host, and 29 on macOS. These totals include B01–B06.
The coordinator writes one development round report and eleven host reports for the 360 planned keys.
See [development runs](ROUND.md#development-runs) for the complete command.

The full qualification catalog is incomplete. The `run` command refuses dispatch until that catalog is complete.
Complete filesystem, device, desktop, recovery, and native platform cases remain required for an eleven-host qualification round.

## Coordinator specifications

| Specification | Use |
| --- | --- |
| [Implementation plan](IMPLEMENTATION_PLAN.md) | Build the qualification tool and verify it on the eleven hosts. |
| [Completion checklist](COMPLETION_CHECKLIST.md) | Track test coverage, package reuse and acceptance on the eleven hosts. |
| [Host inventory](../ENVIRONMENT_SETUP/INVENTORY.md) | Configure SSH aliases, remote paths, tool locations, fixtures and assigned devices. |
| [Existing SSH jobs](REMOTE.md) | Run a committed workspace check or a selected native job. |
| [Round procedure](ROUND.md) | Test a saved package, request a fresh build, or resume collection. |
| [Test recipes](RECIPES.md) | Define prerequisite checks, commands, comparisons and native package dispatch. |
| [OS test scripts](ADAPTERS.md) | Select the worker adapter and native observers for each OS. |
| [Case plan](PLAN.md) | Expand case keys, dependencies, scope and deadlines before dispatch. |

## Support matrices

- [Filesystem cases by OS and distribution](FILESYSTEMS.md)
- [Encryption methods by OS and distribution](ENCRYPTION.md)

## Shared cases

| Specification | Cases |
| --- | --- |
| [Targeted workspace checks](WORKSPACE.md) | Run native developer checks for the affected component. |
| [Build and installation](BUILD.md) | B01–B06. Compile, test, package, install and reinstall. |
| [Frontend smoke tests](FRONTENDS.md) | S01–S08. Check the installed CLI, helper, desktop and credential generators. |
| [Installed helper contract](HELPER_SMOKE.md) | S02 native protocol fields, invalid-request refusal, inventory, and physical Mac policy. |
| [Installed desktop window](DESKTOP_WINDOW.md) | S05 window identity, software renderer, readable startup text, normal close, and cleanup. |
| [Scripted desktop input](DESKTOP_INPUT.md) | Fixed native X11 input commands, private typed stdin, and S06/S07 acceptance boundaries. |
| [Create-form mismatch control](DESKTOP_CREATE_MISMATCH.md) | Linux and BSD S07 input, control states, helper execution observation, normal cancellation, and cleanup. |
| [X11 Manage controls](DESKTOP_MANAGE.md) | Fixed volume-row and button states for Linux and BSD storage cases. |
| [X11 desktop storage](DESKTOP_STORAGE.md) | Installed S06 create, unlock, mounted payload, lock, helper, and final release checks on Linux and BSD. |
| [Individual file encryption](FILE_CRYPTO.md) | E01–E11. Check age, GnuPG and OpenSSL CMS. |
| [File dependency isolation](FILE_ISOLATION.md) | E11 discovery paths, native runtime inputs, isolated copies, and required execution boundary. |
| [Storage fixtures](FIXTURES.md) | Prepare the pinned payload, reader seeds and identified devices. |
| [Mounted payload contract](MOUNTED_PAYLOAD.md) | Fixed storage input lock and native descriptor identity before mounted payload I/O. |
| [Mounted namespace contract](MOUNTED_NAMESPACE.md) | Ordered namespace actions, protected payload snapshots, and unrelated-account access controls. |
| [Installed storage frontends](STORAGE_FRONTENDS.md) | S03/S04 command recipes, private helper JSON, package admission, and lifecycle gates. |
| [FreeBSD storage observations](FREEBSD_STORAGE.md) | GELI profile, native source chain, and installed S03/S04 lifecycle admission. |
| [Linux create policy](LINUX_CREATE_POLICY.md) | L08 file and owned-device refusals, exact diagnostics, unchanged bytes, session absence, and cleanup. |
| [Storage lifecycle](STORAGE.md) | V01–V10. Check inner filesystems, directory backings, readers, credentials and persistence. |
| [Application and recovery](REGRESSION.md) | R01–R08. Check application data, close, worker loss and frontend interchange. |

## Native profiles

| Profile | Build hosts | Additional cases |
| --- | ---: | --- |
| [Linux](platforms/LINUX.md) | 6 | L01–L08 and D01–D06. Arch Linux, Debian, Ubuntu, Fedora, openSUSE Leap and Gentoo each have a distribution case. |
| [macOS](platforms/MACOS.md) | 1 | M01–M06. Apple images, encrypted APFS, FSKit and the native guardian. |
| [FreeBSD](platforms/FREEBSD.md) | 1 | F01–F06. GELI, PEFS, guardian close and vanilla CryFS. |
| [NetBSD](platforms/NETBSD.md) | 1 | N01–N06. CGD parameters, FFS journaling, CryFS and graceful ZFS export. |
| [OpenBSD](platforms/OPENBSD.md) | 1 | O01–O05. CRYPTO, two-member RAID1C, confined CryFS and automatic readers. |
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | 1 | Y01–Y08. HAMMER2, private tcplay, patched gocryptfs and native directory supervision. |

## Evidence and verification

| Specification | Use |
| --- | --- |
| [Evidence format](EVIDENCE.md) | Write host records, validate assertions and transfer immutable bundles. |
| [Report contract](REPORT.md) | Classify outcomes and count results by host, suite and case. |
| [All-host template](full-report.html.j2) and [labels](report-labels.json) | Show the full catalog, campaign records, controls and run history. |
| [Round template](report.html.j2) | Render the summary and detail views for each frozen snapshot. |
| [Coordinator acceptance](CONTROL_TESTS.md) | Check restart, duplicate dispatch, bad evidence, scale and operation without a model. |
| [Existing harness map](HARNESS_MAP.md) | Reuse assertions from the existing scripts with the correct evidence class. |
| [Separate campaigns](CAMPAIGNS.md) | Select application, fault, release and platform recovery checks. |
