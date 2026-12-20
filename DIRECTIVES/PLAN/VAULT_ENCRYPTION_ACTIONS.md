# Remove the Encryption action group

- [ ] Remove `enableEncryption`, `disableEncryption`, `replaceEncryption` and `migrateEncryption` from the core, CLI and desktop for Vault and Directory.
- [ ] Delete the associated LUKS and APFS handlers, migration workflow and empty action group.
- [ ] Update the QA catalog, action counts and docs. Document manual copying between mounts and verification before deleting originals.
- [ ] Verify all four removed subcommands fail without modifying storage. Keep `create`, `mount` and `unmount` working.
