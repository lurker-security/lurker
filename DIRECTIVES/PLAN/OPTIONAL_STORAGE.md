# Optional storage dependencies and tests

Status — TODO

Keep these dependencies optional for operations that do not need them. Use only
[eligible dependencies](../SPECS/DEVELOPMENT.md#filesystem-sources)
in Setup recipes and keep Doctor checks read-only. Report a missing prerequisite
only against the operation that needs it. Work over SSH without KVM changes.

## Filesystem support

- [ ] **NetBSD HAMMER2.** Use the [existing builder](../BUILD_AND_PACKAGING/packaging/bsd-packaging.md#netbsd)
  to produce the package for the selected GENERIC kernel and architecture.
  Include the corresponding source and publish the matching package with
  the release. Have Setup install that package on the test host and load
  the matching module. Check the formatter, mount tool and live module.
  Test a CGD/HAMMER2 file vault.
- [ ] **Linux ZFS.** On Arch Linux, Debian, Fedora, openSUSE and Gentoo,
  check for stable OpenZFS tools and a matching packaged module on the stock
  kernel. Check official repository origin and the supported release channel
  for both tools and module. Include Debian `contrib` and Gentoo's stable
  source and binary repositories. Allow automatic package-managed module
  builds. Where official packages are missing, evaluate upstream packages
  for the same stable kernel. Check Ubuntu's existing tools and module
  separately. Add verified packages to the optional Setup recipes.
  Prove each route on a clean installation with a LUKS2/ZFS file vault.
  A previously installed custom module cannot establish this. Preserve
  working hosts and leave ZFS unavailable where a clean install fails.

For both checks, create, open, write, close, reopen and compare the data.

## Release delivery

- [ ] **Filesystem helpers.** Check whether users can install the exact
  capabilities of Linux `lurker-fs`, the macOS and FreeBSD guardians
  and the patched macOS exFAT backing driver. For each missing component,
  [include the source and build](../BUILD_AND_PACKAGING/BUILD.md#experimental-filesystems-and-companion-packages)
  and verify installation and upgrade without a development checkout.
  Keep administrator approval of macFUSE separate.
- [ ] **Experimental cases.** Reconcile the [executable inventory](../TEST_SUITES/CASE_SELECTION.md)
  with the packaged operations and documented prerequisites. Distinguish
  a missing dependency from an operation the product disables. Keep
  refusal checks and report experiments separately. For Linux HAMMER2,
  check upstream package availability and the existing builder's kernel
  requirements against each target. Limit writes to disposable images.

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
