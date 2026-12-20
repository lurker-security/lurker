# Remove Enable, Disable and Replace Encryption

- [ ] Remove `enableEncryption`, `disableEncryption` and `replaceEncryption` from the core, CLI and desktop, including their LUKS1, LUKS2 and APFS handlers.
- [ ] Update the QA catalog, action counts and docs. Document copying files into or out of a mounted vault and verifying the copy before deleting originals.
- [ ] Test that all three removed subcommands fail without modifying storage. Preserve `create` and `migrateEncryption`.
