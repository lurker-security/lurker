# macOS guardian and native filesystem tools

Build the arm64 [VeraCrypt Btrfs and XFS guardian](../../../BUILD_AND_PACKAGING/packaging/macos-backends.md)
for regular files with `tools/environment/scripts/build-macos-lkl-filesystem-driver.py`.
Supply the LKL source, matching archive, SHA-256 and include directory
from the [release inputs](../../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
Use the builder's host FLUSH and symbol checks. Build the native
formatter dependencies with `tools/environment/scripts/build-macos-ntfs2btrfs.py`
and `tools/environment/scripts/build-macos-xfsprogs.py`.

Install the guardian under
`/usr/local/libexec/lurker-filesystems/native-guardian-v2`, containing
`lklfuse-macfuse`, `mkfs.xfs`, `mkntfs` and `ntfs2btrfs`. It may be an
administrator-controlled link to a versioned protected prefix. Every resolved
component and ancestor must be root-owned without group/other write access.
Use the trusted installer to copy the reviewed files. Run drivers and
formatters as the login user, never through sudo.
Install and approve macFUSE separately.
