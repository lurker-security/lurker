# macOS native filesystem guardian

Core records distinct `NativeGuardianXfs`/`NativeGuardianBtrfs` session kinds,
so a legacy helper rejects them before its old close path. The desktop requires
integer `macos_native_guardian_protocol=1` before sending Auto/VC requests or
credentials. New Create uses the native formatter on a private blank image,
copies only fresh metadata into the authenticated regular-file view, then
initializes the new root to the caller UID/GID and 0700 through the real worker.
Ordinary open preserves metadata. XFS uses the documented compatible mkfs7.3
feature selection; Btrfs uses the pinned native mkntfs/ntfs2btrfs fresh conversion
and preserves its read-only metadata image. No VM or network transport is selected.

The core journal binds encrypted source, decrypted regular-file geometry/inode,
status inode, component hash, guardian/worker PID and birth, boot, underlay and
actual native FSID. Normal close first unmounts through the native OS, then
requires a fresh authenticated clean reply with actual owned worker exit0 and
all drain/flush/custody checks. Only then may VeraCrypt close. A further live
RETIRE exchange proves service exit0 before the journal is removed. A failed or
uncertain phase preserves the provider/session; a recovery call must obtain live
authority again. The recorded versioned driver path remains authoritative for
closing existing sessions after a prerequisite upgrade.

Current route scope is writable regular-file VeraCrypt containers only. Apple,
mapped/character, physical-device and read-only requests do not silently fall
back. Minimum encrypted-file sizes are 513MiB XFS and 2049MiB Btrfs including
headers. Existing legacy sessions retain their old close implementation; new
sessions never launch the legacy VM/SSHFS route.

See the [host prerequisite](../../../DIRECTIVES/ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md).
