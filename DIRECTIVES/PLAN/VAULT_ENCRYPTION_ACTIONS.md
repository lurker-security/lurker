# Remove Enable Encryption and Disable Encryption

- [ ] Remove `enableEncryption` and `disableEncryption` from the core, CLI and desktop, including their LUKS2 and APFS handlers.
- [ ] Update the QA catalog, action counts and docs. Document copying files into or out of a mounted vault and verifying the copy before deleting originals.
- [ ] Test that both removed subcommands fail without modifying storage. Preserve `create`, `replaceEncryption` and `migrateEncryption`.
