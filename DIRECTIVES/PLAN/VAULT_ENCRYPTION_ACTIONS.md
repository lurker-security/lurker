# Simplify public actions

## Remove the Encryption action group

- [ ] Remove `enableEncryption`, `disableEncryption`, `replaceEncryption` and `migrateEncryption` from the core, CLI and desktop for Vault and Directory.
- [ ] Delete the associated LUKS and APFS handlers, migration workflow and empty action group.
- [ ] Update the QA catalog, action counts and docs. Document manual copying between mounts and verification before deleting originals.
- [ ] Verify all four removed subcommands fail without modifying storage. Keep `create`, `mount` and `unmount` working.

## Remove Resize

- [ ] Remove `resize` from the core, CLI and desktop for LUKS1, LUKS2, Apple encrypted disk images and GELI.
- [ ] Update help, docs, action counts and QA. Verify `resize` is rejected without modifying storage.

## Remove Convert

- [ ] Remove `convert` from the core, CLI and desktop. Delete LUKS and Apple disk image conversion and the CryFS and Cryptomator `--upgrade` paths.
- [ ] For each Lurker build, create new gocryptfs, CryFS and Cryptomator directories in the newest stable format that the backend bundled with that build can create. Never upgrade existing directories on mount.
- [ ] Update help, docs, action counts and QA. Test that `convert` is rejected and verify the format of newly created directories for all three methods.

## Remove Change Key from File

- [ ] Remove `changeKey` for age, GnuPG and OpenSSL from the core, CLI and desktop. Keep it for Vault and Directory.
- [ ] Update help, docs and QA. Verify all three File methods reject `changeKey` without modifying private keys.

## Remove the public Method List action

- [ ] Remove `methodList` from the CLI and desktop. Keep `--help` for supported methods, actions and syntax.
- [ ] Keep runtime compatibility and dependency checks internal, including capabilities for each [vault mode](../../docs/usage.md#luks-and-veracrypt-file-modes).
- [ ] Show unavailable methods and reasons in desktop selectors. Report missing dependencies when an affected CLI command runs.

## Rename Method Benchmark

- [ ] Rename `methodBenchmark` to `benchmark` in the CLI and “Method Benchmark” to “Benchmark” in the desktop. Update help, docs and tests. Keep benchmark behavior unchanged.
