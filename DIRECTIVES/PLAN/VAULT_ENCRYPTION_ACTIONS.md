# Simplify public actions

## Remove the Encryption action group

- [ ] Remove `enableEncryption`, `disableEncryption`, `replaceEncryption` and `migrateEncryption` from the core, CLI and desktop for Vault and Directory.
- [ ] Delete the associated LUKS and APFS handlers, migration workflow and empty action group.
- [ ] Update the QA catalog, action counts and docs. Document manual copying between mounts and verification before deleting originals.
- [ ] Verify all four removed subcommands fail without modifying storage. Keep `create`, `mount` and `unmount` working.

## Remove the public Method List action

- [ ] Remove `methodList` from the CLI and desktop. Keep `--help` for supported methods, actions and syntax.
- [ ] Keep runtime compatibility and dependency checks internal, including [per-mode capabilities](VAULT_PRIVILEGE_MODES/README.md) previously planned for `methodList --json`.
- [ ] Show unavailable methods and reasons in desktop selectors. Report missing dependencies when an affected CLI command runs.

## Rename Method Benchmark

- [ ] Rename `methodBenchmark` to `benchmark` in the CLI and “Method Benchmark” to “Benchmark” in the desktop. Update help, docs and tests. Keep benchmark behavior unchanged.
