# Lurker test suites

A qualification round builds one committed revision on eleven SSH hosts.
Each host builds its own native package and tests the installed product.
The coordinator collects verified host results and publishes one HTML report with summary and detail views.

This directory specifies the future test runner. The case definitions, expected results and report rules are fixed.
The runner uses no LLM or AI agent for setup, execution, analysis or reporting.
Random test credentials and native encryption randomness are permitted. Compare operations, identities and restored bytes.

## Run a round

1. Start from a clean clone. Select the product commit.
2. Prepare the eleven hosts using the [environment and packaging specifications](../ENVIRONMENT_SETUP/README.md).
3. Fill in the TOML inventory. Assign disposable disks and guest reboot permissions where required.
4. Run the coordinator command specified in [Round procedure](ROUND.md).
5. Open `reports/REVISION/index.html` under the local round directory.
6. Open the detail view for a case's assertions, redacted log and cleanup evidence.

Use all eleven hosts for every submitted change and build.
An unavailable host or prerequisite stays visible in the report.
Only a verified passing round qualifies the candidate within its recorded scope.

## Coordinator specifications

| Specification | Use |
| --- | --- |
| [Host inventory](../ENVIRONMENT_SETUP/INVENTORY.md) | Configure SSH aliases, remote paths, tool locations, fixtures and assigned devices. |
| [Existing SSH jobs](REMOTE.md) | Run a committed workspace check or a selected native job. |
| [Round procedure](ROUND.md) | Clone the exact commit, build, resume observation and collect a round. |
| [Test recipes](RECIPES.md) | Define setup locks, commands, comparisons and native package dispatch. |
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
| [Individual file encryption](FILE_CRYPTO.md) | E01–E11. Check age, GnuPG and OpenSSL CMS. |
| [Storage fixtures](FIXTURES.md) | Prepare the pinned payload, reader seeds and identified devices. |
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
| [Report contract](REPORT.md) | Classify outcomes and build the host and round views. |
| [HTML template](report.html.j2) | Render both offline views from the same verified data. |
| [Coordinator acceptance](CONTROL_TESTS.md) | Check restart, duplicate dispatch, bad evidence, scale and operation without a model. |
| [Existing harness map](HARNESS_MAP.md) | Reuse assertions from the existing scripts with the correct evidence class. |
| [Separate campaigns](CAMPAIGNS.md) | Select application, fault, release and platform recovery checks. |
