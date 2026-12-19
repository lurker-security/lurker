# Optional storage dependencies and tests

Status — TODO

## Filesystem support

- [ ] **NetBSD HAMMER2.** Ship the optional [module and tools](../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
  with their source. Install the package through Setup and test a CGD/HAMMER2 vault.
- [ ] **Linux ZFS.** Add [OpenZFS packages](../ENVIRONMENT_SETUP/LINUX.md#kernel-and-filesystem-preparation)
  to optional Setup recipes where available. Test a LUKS2/ZFS vault.

For both, write data, close the vault, reopen it and compare the contents.

## Release delivery

- [ ] **Filesystem helpers.** Include Linux `lurker-fs`, the macOS and FreeBSD
  guardians and the patched macOS exFAT driver in the [release build](../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
- [ ] **Experimental cases.** Align the [case inventory](../TEST_SUITES/CASE_SELECTION.md)
  with enabled operations. Keep refusal checks for disabled operations.
- [ ] **Linux HAMMER2.** Where packages are missing, ship the module and
  formatter from the [builder](../../tools/environment/scripts/build-linux-hammer2.py).
  Enable and test experimental creation and writes on disposable images.

## Targeted tests

- [ ] **FreeBSD shutdown.** Keep the [bundled service](../../lurker/native/freebsd/README.md)
  disabled by default. Configure only the private test mount, verify
  `oneplan` and measure close time. Run F06 (GELI/XFS) and V10 (GELI/UFS2).
- [ ] **NetBSD shutdown.** Install and verify the [test-only ZFS hook](../ENVIRONMENT_SETUP/native/netbsd/README.md#zfs-shutdown-hook-for-n06).
  Run N06 with CGD/ZFS. Require clean export and normal import of the same pool.
  For both hosts, require reboot permission and verify file hashes after reboot.
- [ ] **BSD devices.** Register only explicitly assigned disposable disks in
  the untracked `tools/conf/site.toml`. Verify [identity and geometry](../ENVIRONMENT_SETUP/INVENTORY.md#assigned-resources)
  and confirm each target is idle before any write. Run the matching file
  cases first. Leave unassigned cases blocked.

| Host | Disposable disks with 512-byte sectors | Stable device cases |
| --- | --- | ---: |
| NetBSD | One ATA/SATA disk with an FFS GPT partition of at least 1025 MiB | 8 |
| OpenBSD | Two whole SCSI disks for CRYPTO and RAID1C, plus one partitioned SCSI disk for VeraCrypt | 12 |
| DragonFly BSD | One ATA disk with a HAMMER2 GPT partition of at least 512 MiB | 5 |

Run only the selected cases on their stable OS targets. Remove temporary fixtures and restore
test-only settings after each run. Keep one result line per affected host.
