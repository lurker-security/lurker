# Lurker test suites

Follow the [independent tools decision](SCOPE.md#independent-tools). QA takes
[existing packages](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs) and checks the prepared
hosts directly. [Setup](../ENVIRONMENT_SETUP/README.md) and
[Build](../BUILD_AND_PACKAGING/README.md) have separate commands, outputs and reports.
See the [package qualification criteria](ACCEPTANCE.md).

Open the [HTML test case inventory](../../docs/qa/TEST_CASES.html) to search procedures by host, inspect each variant’s checks, and find planned cases and separate campaigns.

The inventory uses the executable catalog, [case descriptions](../../tools/qa/cases/inventory.json),
[report labels](../../tools/qa/templates/report-labels.json) and the [inventory template](../../tools/qa/templates/test-cases.html.j2).
Update the QA descriptions when a procedure or expected result changes.
From `tools/qa`, run `python generate_inventory.py` after a change to these
inputs or the selection rules. Use `python generate_inventory.py --check`
to compare the committed example with the planner. The public page always uses
`tools/conf/site.toml.example`. For a private page, run
`python generate_inventory.py --output /path/to/index.html`. This reads the
permissions and disk assignments from `tools/conf/site.toml`. Use `--config`
to override the private path. It does not
contact the hosts or read test results. The page shows the selected tests before
runtime checks. Build checks, duplicate names and unavailable variants have
separate filters.

Open `OUTPUT_ROOT/test/full-report/index.html` for the [all-host report](ROUND.md#read-the-all-host-report). The coordinator updates it after collection. Before the first run, use `lurker-test full-report --destination ./preview` and open `preview/index.html`. The same template shows every case in both reports.

Use the [package console](ROUND.md#package-console) for full runs and
[selected pilots](ROUND.md#test-an-existing-candidate) for development.
Both commands require `--build BUILD_ID`.

This directory specifies the full test runner. The case definitions, expected results and report rules are fixed.
The runner uses no LLM or AI agent for preflight, execution, analysis or reporting.
Random test credentials and native encryption randomness are permitted. Compare operations, identities and restored bytes.

Set [host permissions](SCOPE.md#host-permissions) separately for normal reboots, hardware stress and physical devices. Each defaults to false.
Follow the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac) for all macOS tests.
The Mac selection includes the refusal and recovery cases on private fixtures.

## Using the specifications

Use the [round procedure](ROUND.md) for dispatch and collection. A full QA
pass requires verified results for all applicable cases and cleanup on eleven hosts.
The two report views summarize the round and show individual assertions.

Check the [QA catalog](CASE_SELECTION.md) before full dispatch. The
generated inventory includes retained experiments. A selected row does
not establish [stable eligibility](../SPECS/DEVELOPMENT.md) or authorize
installing experimental prerequisites.

## Coordinator specifications

| Specification | Use |
| --- | --- |
| [Acceptance](ACCEPTANCE.md) | Verify independent execution, package reuse, recovery and report replay. |
| [Host inventory](../ENVIRONMENT_SETUP/INVENTORY.md) | Configure SSH aliases, remote paths, tool locations, fixtures and assigned devices. |
| [Round procedure](ROUND.md) | Test supplied packages, resume collection or replay reports. |
| [Test recipes](RECIPES.md) | Define prerequisite checks, commands, comparisons and native package dispatch. |
| [OS test scripts](ADAPTERS.md) | Select the worker adapter and native observers for each OS. |
| [Case plan](CASE_SELECTION.md) | Expand case keys, dependencies, scope and deadlines before dispatch. |

## Support matrices

- [Filesystem cases by OS and distribution](FILESYSTEMS.md)
- [Encryption methods by OS and distribution](ENCRYPTION.md)

## Shared cases

| Specification | Cases |
| --- | --- |
| [Targeted workspace checks](WORKSPACE.md) | Run native developer checks for the affected component. |
| [Package installation](PACKAGE_INSTALLATION.md) | B05 and B06. Verify the supplied package, reuse or install it, then restore the host. See [Build checks](../BUILD_AND_PACKAGING/CHECKS.md) for separate source and release checks. |
| [Frontend smoke tests](FRONTENDS.md) | S01–S08. Check the installed CLI, helper, desktop and credential generators. |
| [Installed helper contract](HELPER_SMOKE.md) | S02 native protocol fields, invalid-request refusal, inventory and Mac safeguards. |
| [Installed desktop window](DESKTOP_WINDOW.md) | S05 window identity, software renderer, native response, normal close, and cleanup. |
| [Scripted desktop input](DESKTOP_INPUT.md) | Fixed native X11 input commands, private typed stdin, and S06/S07 acceptance boundaries. |
| [Create-form mismatch control](DESKTOP_CREATE_MISMATCH.md) | Linux and BSD S07 input, field checks, helper execution observation, normal cancellation, and cleanup. |
| [X11 Manage controls](DESKTOP_MANAGE.md) | Input order, volume identity and native storage transitions on Linux and BSD. |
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
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | 1 | Y01, Y02 and Y08 cover native vaults. Y03–Y07 remain inactive. |

## Evidence and verification

| Specification | Use |
| --- | --- |
| [Evidence format](EVIDENCE.md) | Write host records, validate assertions and transfer immutable bundles. |
| [Report contract](REPORT.md) | Classify outcomes and count results by host, suite and case. |
| [All-host template](../../tools/qa/templates/full-report.html.j2) and [labels](../../tools/qa/templates/report-labels.json) | Show the full catalog, campaign records, controls and run history. |
| [Round template](../../tools/qa/templates/report.html.j2) | Render the summary and detail views for each frozen snapshot. |
| [Coordinator acceptance](CONTROL_TESTS.md) | Check restart, duplicate dispatch, bad evidence, scale and operation without a model. |
| [Script mapping](SCRIPT_MAPPING.md) | Reuse assertions from the existing scripts with the correct evidence class. |
| [Separate campaigns](CAMPAIGNS.md) | Select application, fault, release and platform recovery checks. |
