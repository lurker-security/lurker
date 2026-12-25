# Lurker Test Suites

Run this command in Bash on the coordinator. Use the ID of a published release.

```bash
lurker-test all --build BUILD_ID
```

The [module settings](../../tools/conf/test-modules.toml) currently enable
only the CLI. To select the CLI explicitly on all 11 hosts, use this command.

```bash
lurker-test all --build BUILD_ID --suite cli
```

Both commands use the [host exclusions](CASE_SELECTION.md#host-exclusions).
The coordinator prints the round ID. It waits for the workers, collects
their reports and prints `qualification_report`.
Open that file. Copy its parent directory to keep the report and all its
evidence together. Use `lurker-test verify-report DIRECTORY` to check the copy.

Use the [tool guide](../../tools/README.md) for installation and
[site settings](../ENVIRONMENT_SETUP/INVENTORY.md). See the
[round procedure](ROUND.md) to stop a round, run a pilot, recover a host or check a report.

## Scope

The suite tests the installed CLI. The desktop module is disabled.
B05 checks the supplied release
and uses or installs it. B06 restores the initial installation. These two
host operations do not increase product case counts. [Setup](../ENVIRONMENT_SETUP/README.md)
and [Build](../BUILD_AND_PACKAGING/README.md) have their own commands.

The planner fixes the procedures, data requirements, comparisons and
report template before dispatch. Scripts control every action. A model
or an operator cannot select a response during a case. The suite uses
private credentials and compares results such as file identity and restored bytes.

Physical disk encryption and experimental filesystems are disabled.
A site permission cannot enable them. See [scope](SCOPE.md) and
[case selection](CASE_SELECTION.md).

## Case inventory

Open the [case list](../../docs/qa/TEST_CASES.html). It groups the
variants that apply to all hosts, to some hosts and to one host.
Use the platform and group filters to see individual procedures.
The list gives planned coverage. The [report](REPORT.md) gives actual results.

The [generator](../../tools/qa/generate_inventory.py) uses the product plan,
[case descriptions](../../tools/qa/cases/inventory.json),
[labels](../../tools/qa/templates/report-labels.json) and
[inventory template](../../tools/qa/templates/test-cases.html.j2).
After a change, run the first two commands from the repository root.
Use the third command for a separate list with private site permissions.

```bash
python tools/qa/generate_inventory.py
python tools/qa/generate_inventory.py --check
python tools/qa/generate_inventory.py --output /path/to/private/inventory.html
```

## CLI and storage

| Specification | Coverage |
| --- | --- |
| [Encryption](ENCRYPTION.md) and [filesystems](FILESYSTEMS.md) | Supported methods and stable formats |
| [Storage](STORAGE.md) and [storage actions](STORAGE_FRONTENDS.md) | Vault and directory cases, refusals, metadata and restart |
| [Fixtures](FIXTURES.md), [file content](MOUNTED_PAYLOAD.md) and [namespace](MOUNTED_NAMESPACE.md) | Private input, writes, reads, names and access |
| [File actions](FILE_CRYPTO.md) and [dependency isolation](FILE_ISOLATION.md) | E01 to E11 with age, GnuPG and OpenSSL |
| [Interfaces](FRONTENDS.md) | CLI actions, options, help and credentials |
| [Regression](REGRESSION.md) | Persistence, recovery, credentials and CLI and desktop exchange |
| [Guardian](GUARDIAN.md) and [FreeBSD storage](FREEBSD_STORAGE.md) | Native lifetime and close checks |
| [Linux create policy](LINUX_CREATE_POLICY.md) | Excluded create profiles |

## Desktop

| Specification | Coverage |
| --- | --- |
| [Window](DESKTOP_WINDOW.md) and [input](DESKTOP_INPUT.md) | Window identity, controls, rendering, screenshots and file actions |
| [Storage](DESKTOP_STORAGE.md) and [Manage controls](DESKTOP_MANAGE.md) | Create, open, write, close and read back |
| [Password mismatch](DESKTOP_CREATE_MISMATCH.md) | Refusal before creation and normal cancellation |
| [Helper](HELPER_SMOKE.md) | Capabilities, protocol and invalid requests |

## Native profiles

| Profile | Hosts | Examples |
| --- | ---: | --- |
| [Linux](platforms/LINUX.md) | 6 | Arch Linux, Debian, Fedora, Gentoo, openSUSE Leap and Ubuntu. Check privilege modes, key slots, replacement and Wayland. |
| [macOS](platforms/MACOS.md) | 1 | Apple Encryption on files and devices, plus normal reopen |
| [FreeBSD](platforms/FREEBSD.md) | 1 | GELI geometry, guardian close and busy Cryptomator |
| [NetBSD](platforms/NETBSD.md) | 1 | CGD, NTFS access, CryFS and ZFS shutdown |
| [OpenBSD](platforms/OPENBSD.md) | 1 | CRYPTO, CryFS and read-only import |
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | 1 | LUKS1, VeraCrypt, HAMMER2 and FAT32 exchange |

## Execution and evidence

- Use the [installation rules](PACKAGE_INSTALLATION.md), [recipes](RECIPES.md)
  and [native adapters](ADAPTERS.md) to run a case.
- Use the [evidence rules](EVIDENCE.md), [report format](REPORT.md)
  and [product template](../../tools/qa/templates/product-report.html.j2) to check a package.
- See [acceptance](ACCEPTANCE.md), [controls](CONTROL_TESTS.md),
  [script mapping](SCRIPT_MAPPING.md) and [support criteria](SUPPORT.md) for verification.
- [Campaigns](CAMPAIGNS.md) and [component checks](WORKSPACE.md) are separate.
