# Experimental macOS ext4 backing

This maintainer recipe describes a candidate for a stable OS. Follow the
[filesystem limits](../../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).
For an experiment, use an installable driver or [supply the source, patch
and build](../../../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions)
with the release. Use disposable data only.

The FUSE-T FSKit transport lacks the hard links and exclusive rename
used for CryFS block publication. The macFUSE variant explored a
different transport. Changing transport leaves the upstream writer's
data-loss warning in effect.

Use fuse-ext2 revision `ae35afb9ab08d87c66c1e021df792b3a7c4308b0`:
https://github.com/alperakcan/fuse-ext2

Apply `fuse-ext2-macfuse-xattr.patch` only to the macFUSE variant. Its SDK uses a
five-argument getxattr callback; reject nonzero positions explicitly. Keep the
four-argument FUSE-T build separate.

Build as the login user with the separately installed macFUSE SDK and e2fsprogs:

```sh
./configure --prefix=/absolute/private/stage \
  CPPFLAGS="$(pkg-config --cflags fuse) -I/opt/homebrew/opt/e2fsprogs/include -D_FILE_OFFSET_BITS=64" \
  LDFLAGS="-L/usr/local/lib -Wl,-rpath,/usr/local/lib -L/opt/homebrew/opt/e2fsprogs/lib" \
  LIBS="$(pkg-config --libs-only-l fuse)"
make -C fuse-ext2 -j1 fuse-ext2
codesign --force --sign - fuse-ext2/fuse-ext2
otool -L fuse-ext2/fuse-ext2
```

Build the CLI target only; the historical optional Objective-C installer is not
needed. Install the reviewed executable separately as
`/usr/local/libexec/lurker-filesystems/fuse-ext2-macfuse`, owned by root:wheel,
mode 0755. Never execute the user-writable build with sudo.
The current recipe installs the driver separately. The macFUSE kernel extension remains a host prerequisite.

For a newly created disposable filesystem, e2fsprogs can initialize the root's
login-user ownership with `-E root_owner=UID:GID` and a private empty `-d` seed.
Mount with `fuse-ext2-macfuse IMAGE MOUNTPOINT -o rw+,debug`; the debug option
keeps this development driver in the foreground. Normal unmount must precede
closing its image. Do not change ownership of an existing filesystem on open.

## gocryptfs namespace configuration

For this scoped configuration, mount the separately installed backing driver
with `-o rw+,debug,noapplexattr`. This denies `com.apple.*` extended attributes
on ciphertext backing storage. It does not remove or hide existing sidecars,
repair existing vaults, or qualify arbitrary xattr/resource-fork workloads.
Keep existing ciphertext intact if it already exhibits the default failure.
Lurker does not remount unrelated backing volumes or clean their metadata.

Primary descriptions:
https://github.com/macfuse/macfuse/wiki/Mount-Options
https://raw.githubusercontent.com/rfjakob/gocryptfs/756cd453d7afe69fd2a00a7592fd2d9869a6f756/internal/fusefrontend/node_dir_ops.go
