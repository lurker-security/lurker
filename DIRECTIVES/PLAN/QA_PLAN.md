# CLI Test Suites revision

Read [the current request](QA_NOTES.md#current-request) and
[the architecture goals](QA_RE_ARCH.md) before each phase and after each
context reset. Keep reports outside Git. Use the current published release
on the 11 hosts. The previous cleanup removed the old rounds and packages.
See revision `8db0ad243` for the earlier checks.

## Development

- [x] Check the module settings. Desktop, physical disk and experimental
  filesystem tests are disabled in `tools/conf/test-modules.toml`.
- [x] Check CLI help, passphrase generation, Linux FAT32 in each mode,
  BSD mount path lengths and independent macOS M05 selection.
- [ ] Compare the CLI cases with the current actions, options, storage
  lifecycle, authority, runtime paths and support catalog. Check the
  case matrix and host exclusions. Keep the original operator CSV.
- [ ] Move remaining case administration to the Test Executor. Use shared
  adapters for native observations. Check grants, release, installation
  restoration, first failure and host reports.
- [x] Select unexecuted host and case keys from verified reports. Keep
  completed results and exclusions. Check the selection with local controls.
- [ ] Verify the CLI plan, inventory and local controls before dispatch.

## Validation

- [ ] Run the complete CLI plan on the 11 hosts. Verify each report, the
  combined report and all resource releases. Keep B05 and B06 separate.
- [ ] Check FreeBSD V02 and V09, the mount observer and grant release after
  an observation error. Check openSUSE S03 and the Arch Linux vault cases.
- [ ] Run only remaining cases until all eligible keys have an outcome.
  Record any host prerequisite or unresolved resource that prevents a run.
- [ ] Classify every failure by its first failed step. Keep product
  failures. Fix suite defects together. Repeat the full cycle after fixes.
- [ ] Check that the final totals match the verified evidence. Check host
  release and report paths. Update the Test Suites specifications.
