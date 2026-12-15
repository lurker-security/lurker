# macOS guardian and native filesystem tools
Build the external arm64 macFUSE driver with `tools/lurker-lab/scripts/prerequisites/build-macos-lkl-filesystem-driver.py`. Supply the pinned LKL source, matching archive, verified SHA-256 and matching include directory. Keep the native filesystem driver outside the application bundle. Use `tools/lurker-lab/scripts/prerequisites/build-macos-ntfs2btrfs.py` and `tools/lurker-lab/scripts/prerequisites/build-macos-xfsprogs.py` for native formatter dependencies. Use the builder's pinned inputs, host FLUSH and symbol checks. Install the reviewed binaries in administrator-controlled locations and configure the native guardian. The supported Btrfs and XFS routes use regular VeraCrypt files.


The separately installed prerequisite directory is
`/usr/local/libexec/lurker-filesystems/native-guardian-v2`, containing
`lklfuse-macfuse`, `mkfs.xfs`, `mkntfs` and `ntfs2btrfs`. It may be an
administrator-controlled link to a versioned protected prefix. Every resolved
component and ancestor must be root-owned without group/other write access.
Drivers and formatters always execute as the login user. Never sudo an input
artifact; use the trusted native install tool to copy reviewed bytes first.
macFUSE and filesystem tools remain external prerequisites, outside the app/DMG.
