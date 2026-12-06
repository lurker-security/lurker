# NetBSD cases

Use the native amd64 package. Test CGD with passwords and CryFS with its fixed password profile.
Use FFSv2 for default fixtures. Record the puffs, ReFUSE and perfuse prerequisites and user-mount permissions.

| Case | Backend and source | Filesystems |
| --- | --- | --- |
| V01 | CGD on a regular file and a checked GPT wedge | ext4, ufs1, ufs2, hammer2, ntfs, exfat, zfs, fat32 |
| V02 | CryFS on CGD file and wedge backings | ext4, ufs1, ufs2, hammer2, ntfs, zfs |

Use the NetBSD ext4 feature profile. Verify active WAPBL for writable FFS and the write-enabled external HAMMER2 driver.
Exclude exFAT as a CryFS backing. Btrfs, XFS and APFS have no qualified product route.
Keep VeraCrypt, gocryptfs and Cryptomator outside the positive matrix.

| ID | Procedure | Required result |
| --- | --- | --- |
| N01 | Create a CGD image. Move its parameter file aside after close. Restore it after a failed open. | Open requires the original sidecar. After restoration, the FFS verifier and five hashes match. Preserve both original files. |
| N02 | Create on the assigned wedge. Reopen with its recorded GPT UUID and geometry. | The root-owned recovery record under `/var/db/lurker-cgd/` binds that UUID. Revalidate the wedge before close. |
| N03 | Try permission and named ACL changes on a CGD NTFS fixture. | Mounted files retain the fixed caller UID/GID and mode policy. The driver cannot grant the requested named ACL. |
| N04 | Run the CryFS namespace workload on NTFS. Close CryFS first, then request normal backing close once. | Require a successful first close. Record an actual EBUSY as failure. A later ordinary close can release the fixture. Preserve both observations. |
| N05 | Test the documented shared writable mapping limit on a disposable CryFS mount. | Verify ordinary file writes and reads. Record the unavailable shared writable mapping separately. Give no application WAL credit. |
| N06 | Reboot an assigned guest with a CGD/ZFS fixture under the documented graceful pool-export configuration. | Match the pool GUID, recovery parameters, new boot identity and five reopened hashes. Forced import fails this case. |

Use `crates/lurker-core/src/bsd/netbsd/filesystems.rs` for the driver paths.
Use `native/netbsd/README.md` for the exact host prerequisites.
The first-close regression and configured export evidence are in `DIRECTIVES/PLAN/HOST_FINISH_20261128/results/netbsd-close-investigation.md` and `results/netbsd.md`.
Never classify a missing sidecar, forced import or successful retry as a clean first open or close.
