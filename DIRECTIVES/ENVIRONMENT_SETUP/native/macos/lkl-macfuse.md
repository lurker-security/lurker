# macOS guardian and native filesystem tools

Build the arm64 [VeraCrypt Btrfs and XFS guardian](../../../BUILD_AND_PACKAGING/packaging/macos-backends.md)
for regular files with `tools/environment/src/builders/build-macos-lkl-filesystem-driver.py`.
Supply the LKL source, matching archive, SHA-256 and include directory
from the [release inputs](../../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
Use the builder's host FLUSH and symbol checks. Build the native
formatter dependencies with `tools/environment/src/builders/build-macos-ntfs2btrfs.py`
and `tools/environment/src/builders/build-macos-xfsprogs.py`.

The app ships `lklfuse-macfuse`, `mkfs.xfs`, `mkntfs` and `ntfs2btrfs`
in `Contents/Helpers`. Use an administrator-controlled app or have an
administrator copy the four tools to
`/usr/local/libexec/lurker-filesystems/native-guardian-v2`.
Each resolved component and ancestor must be root-owned without group or
other write access. Run the tools as the login user.

## Check the installed library

Install FUSE-T first. Install and approve macFUSE last. Both installers write
`/usr/local/lib/libfuse3.4.dylib`. Setup checks its signature with the
guardian's `codesign` requirement for `libfuse3` and team `3T5GSNBU6W`.
The build can use the verified installer SDK even when the installed
library fails this check.

Apply leaves installed casks in place. If FUSE-T replaced the library,
finish any storage recovery and close active mounts before reinstalling
and approving macFUSE. Run `./tools/environment/lurker_env.py doctor --host macos`.
Check that `macos.fuse-t-installation`, `macos.macfuse-installation` and
`macos.macfuse3-runtime` are ready before repeating the
[guardian cases](../../../TEST_SUITES/platforms/MACOS.md).
