# Test Suites revision

Read [the request](QA_NOTES.md) before each phase and after each context reset.
Use scripts for all product tests, decisions, evidence and reports.
Do not change a host or a test in progress. Correct the suite and run it again.
Keep product failures in the report. Use Setup only for a critical prerequisite.

## Work

- [x] Check the catalog and the installed product interface. Identify gaps and obsolete cases.
- [x] Isolate physical disk cases and experimental filesystem cases. Disable both modules for all commands.
- [ ] Select installed product tests only. Remove obsolete cases. Separate CLI and desktop groups.
- [x] Verify the stable vault matrix, reference filesystems, directories, files and platform cases.
- [x] Check CLI help, subcommands, options, arguments and errors against fixed expectations.
- [ ] Check desktop controls, forms, rendering and actions with native input. Protect private data.
- [ ] Save safe screenshots and test logs. Check the evidence and reject invalid files.
- [ ] Generate a separate report package on each host. Use a fixed template.
- [ ] Collect each package in its own directory. Generate one report on the coordinator.
- [ ] Update the specifications, inventory and shell instructions. Check the suite and report tools.
- [ ] Run the command on all 11 hosts with the supplied release. Wait for collection and report generation.
- [ ] Check the reports and final status. Fix suite defects. Repeat the command as necessary.

## Verified selection

- The planner checks 179 writable host, vault method and filesystem combinations.
- OpenBSD also checks read-only VeraCrypt ext4 import.
- All six Linux profiles include 18 login-user combinations each.
- A01 has 30 action cases per host. Each case checks help, options and arguments.
- These checks validate the suite. The installed product run remains open.

## Initial checks

- The 11 release records identify the same product source for the CLI and desktop.
- The catalog includes device cases, experimental formats and old DragonFly folder cases.
- Linux needs login-user LUKS1 and LUKS2 cases. The desktop needs control checks and screenshots.
- The CLI has 30 actions. Check their options against fixed expected values.
- FreeBSD V02 and V09 cover the old F03 and F04 cases. The selection check passed after removal.
- The worker must restore the original installation without a package test cycle.

## Acceptance

Verify the selected cases with code. Verify each link, log and screenshot in the report package.
Keep the report separate from scratch files, caches and internal logs.
Use the same release for each run. Keep evidence and site data outside Git.
Record each completed check here. Keep incomplete work open.
