# Lurker Test Suites

Use the [command center](COMMAND_CENTER.md) to manage SSH hosts, choose
[build files per host](COMMAND_CENTER.md#per-host-build-files), launch campaigns
or individual matrix cells and review jobs in the CLI, terminal or browser.
Follow the [operator guide](../../tools/lurker-test-suites/README.md) to prepare
the project's Python environment and private site.

For a synchronous qualification run, use this command from the repository root
in the prepared environment. Supply the ID of a published release.

```bash
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID
```

The installed package tests cover only the CLI. To select the CLI explicitly on all 11 hosts, use this command.

```bash
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID --suite cli
```

Both commands use the [host exclusions](CASE_SELECTION.md#host-exclusions).
The coordinator prints the round ID. It waits for the workers, collects
their reports and prints `qualification_report`.
Open that file. Copy its parent directory to keep the report and all its
evidence together. Use `./tools/lurker-test-suites/lurker_test.py verify-report DIRECTORY` to check the copy.

Use the [tool guide](../../tools/README.md) for prerequisites and
[site settings](../ENVIRONMENT_SETUP/INVENTORY.md). See the
[round procedure](ROUND.md) to stop a round, run a pilot, recover a host or check a report.

## Scope

B05 checks the assigned package and uses or installs it. B06 restores the initial installation. These two
host operations do not increase product case counts. [Setup](../ENVIRONMENT_SETUP/README.md)
and [Build](../BUILD_AND_PACKAGING/README.md) have their own commands.

The planner fixes the procedures, data requirements, comparisons and
report template before dispatch. Scripts control every action. A model
or an operator cannot select a response during a case. The suite uses
private credentials and compares results such as file identity and restored bytes.

Use files and directories for all CLI cases. The settings in `conf/test-modules.toml` ([example](../../tools/lurker-test-suites/conf/examples/test-modules.toml))
disable experimental filesystems. See [scope](SCOPE.md) and
[case selection](CASE_SELECTION.md).

## Case inventory

Open the [case list](../../docs/qa/TEST_CASES.html). It groups the
variants that apply to all hosts, to some hosts and to one host.
Use the platform and group filters to see individual procedures.
The list gives planned coverage. The [report](REPORT.md) gives actual results.

The [generator](../../tools/lurker-test-suites/src/lurker_lab/suites/planning/inventory.py) uses the product plan,
[case descriptions](../../tools/lurker-test-suites/src/lurker_lab/suites/planning/inventory.json),
[labels](../../tools/lurker-test-suites/templates/report-labels.json) and
[inventory template](../../tools/lurker-test-suites/templates/test-cases.html.j2).
After a change, run the first two commands from the repository root.
Use the third command for a separate list with private site permissions.
Private HTML and CSV exports include assignments for configured native targets.
Hosts sharing a target use the same case keys. The [command center](COMMAND_CENTER.md)
keeps a separate matrix column for each named machine.

```bash
./tools/lurker-test-suites/lurker_test.py inventory
./tools/lurker-test-suites/lurker_test.py inventory --check
./tools/lurker-test-suites/lurker_test.py inventory --output /path/to/private/inventory.html
```

## CLI and storage

| Specification | Coverage |
| --- | --- |
| [Encryption](ENCRYPTION.md) and [filesystems](FILESYSTEMS.md) | Supported methods and stable formats |
| [Storage](STORAGE.md) and [storage actions](STORAGE_FRONTENDS.md) | Vault and directory cases, refusals, metadata and reopen |
| [Fixtures](FIXTURES.md), [file content](MOUNTED_PAYLOAD.md) and [namespace](MOUNTED_NAMESPACE.md) | Private input, writes, reads, names and access |
| [File actions](FILE_CRYPTO.md) and [dependency isolation](FILE_ISOLATION.md) | E01 to E11 with age, GnuPG and OpenSSL |
| [Interfaces](FRONTENDS.md) | CLI actions, options, help and credentials |
| [Regression](REGRESSION.md) | Persistence, recovery and credentials |
| [Guardian](GUARDIAN.md) and [FreeBSD storage](FREEBSD_STORAGE.md) | Native lifetime and close checks |
| [Linux create policy](LINUX_CREATE_POLICY.md) | Excluded create profiles |

## Native profiles

| Profile | Hosts | Examples |
| --- | ---: | --- |
| [Linux](platforms/LINUX.md) | 6 | Arch Linux, Debian, Fedora, Gentoo, openSUSE Leap and Ubuntu. Check privilege modes, key slots and replacement. |
| [macOS](platforms/MACOS.md) | 1 | Apple Encryption on file images and normal reopen |
| [FreeBSD](platforms/FREEBSD.md) | 1 | GELI geometry, guardian close and busy Cryptomator |
| [NetBSD](platforms/NETBSD.md) | 1 | CGD, NTFS access and CryFS |
| [OpenBSD](platforms/OPENBSD.md) | 1 | CRYPTO, CryFS and read-only import |
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | 1 | LUKS1, VeraCrypt, HAMMER2 and FAT32 exchange |

## Execution and evidence

- Use the [installation rules](PACKAGE_INSTALLATION.md), [recipes](RECIPES.md)
  and [native adapters](ADAPTERS.md) to run a case.
- Use the [evidence rules](EVIDENCE.md), [report format](REPORT.md)
  and [product template](../../tools/lurker-test-suites/templates/product-report.html.j2) to check a package.
- See [acceptance](ACCEPTANCE.md), [controls](CONTROL_TESTS.md),
  [test implementation](SCRIPT_MAPPING.md) and [support criteria](SUPPORT.md) for verification.
- Run [component checks](WORKSPACE.md) separately.
