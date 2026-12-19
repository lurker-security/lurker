# Experimental macOS UFS2 writer

**Use disposable images only.** The upstream writer warns of data loss.
UFS2Tool formats the image and fuse-ufs mounts it. Both use BSD-2-Clause.
Install native macFUSE separately.

The adapter refuses directory moves between parents because upstream
leaves `..` and link counts stale. Same-parent renames and regular file
moves work. Extended attributes, ACLs, crash recovery and full metadata
preservation remain unverified.

## Sources

Verify the archives against the [release inputs](../../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
Extract them into private directories. Leave the shared Cargo registry unchanged.

- https://github.com/realchonk/fuse-ufs
- https://crates.io/crates/fuser
- https://github.com/SvenGDK/UFS2Tool

Use the target's `pkgconf`, .NET SDK and user-managed Rust toolchain.
The native macFUSE SDK must provide `/usr/local/lib/pkgconfig` and
`/usr/local/lib/libfuse3.4.dylib`. No private tool is run as root.

## Driver build

Apply these patches in order to the private fuse-ufs source checkout:

1. `fuse-ufs-darwin-foreground.patch`: replace the unavailable Darwin daemon
   call with a foreground-only requirement (`-f`).
2. `fuse-ufs-rw-sync.patch`: implement flush/fsync/fsyncdir through the actual
   backing file, propagate sync errors and reject zero-length writes.
3. `fuse-ufs-initialize-owner.patch`: initialize only a freshly formatted image's
   root UID/GID and mode 0700, then synchronize without mounting it.
4. `fuse-ufs-raw-pointer-block.patch`: zero indirect-pointer blocks with raw bytes;
   upstream's encoded vector prepended a length and wrote past the block boundary.
5. `fuse-ufs-lurker-capabilities.patch`: report `ufs2_write_protocol: 1` so Lurker
   refuses older reader builds without these write/sync fixes.
6. `fuse-ufs-cross-parent-directory-guard.patch`: refuse the unsupported directory
   move before touching either directory.
7. `fuse-ufs-readdir-continuation.patch`: honor nonzero directory offsets so
   enumeration continues beyond the first reply buffer. Advertise
   `ufs2_directory_protocol: 1`; Lurker refuses older truncating drivers.

Apply `fuser-0.16-macos-libfuse3.patch`, then
`fuser-macos-libfuse3-rename.patch` to the private fuser source. The first selects
its existing libfuse3 mount backend while retaining Darwin attribute layouts.
macFUSE 5.3+ disables the old `fuse_mount_compat25` entry point. The second uses
macFUSE's classic eight-byte rename request because fuser does not negotiate the
extended rename capability; the old layout consumed eight filename bytes.
RENAME2 remains 16 bytes. Protocol reference:
https://github.com/macfuse/library/blob/85f89460c4962ae94a84e25037326b22efb7f0e0/include/fuse_kernel.h#L838-L846

Set `FUSER_SOURCE` to the absolute path of the patched private fuser tree.
Run from the patched fuse-ufs source.

```sh
PKG_CONFIG_PATH=/usr/local/lib/pkgconfig \
PKG_CONFIG_LIBDIR=/usr/local/lib/pkgconfig \
cargo --config "patch.crates-io.fuser.path=\"$FUSER_SOURCE\"" \
  build --offline --release -p fuse-ufs
otool -L target/release/fuse-ufs
target/release/fuse-ufs --lurker-capabilities
```

The first offline build requires the locked dependencies to be cached. Fetch
those explicitly beforehand if needed. Review the lockfile: only fuser's source
identity should change. Add `--locked` for subsequent builds. Verify linkage to
`/usr/local/lib/libfuse3.4.dylib` and both `ufs2_write_protocol: 1` and `ufs2_directory_protocol: 1` in the response.

## Formatter build and staging

Apply `ufs2tool-cg0-backup.patch` to the verified UFS2Tool source. It writes the
otherwise omitted cylinder-group-zero backup superblock. From that source:

```sh
export DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet build UFS2Tool.csproj \
  -c Release -o /absolute/private/ufs2tool-runtime
```

The current resolver looks under `/usr/local/libexec/lurker-filesystems/`.
Stage the following files in a private build directory, then copy them into
that administrator-owned host directory:

- `fuse-ufs`: the patched release executable, mode 0755.
- `ufs2tool`: `lurker/native/macos/ufs2tool.sh`, copied with mode 0755.
- `ufs2tool-runtime/`: the complete .NET build output, including `.dll`,
  `.deps.json`, `.runtimeconfig.json` and dependencies.
- Original license notices from all three pinned sources.

Build the tools as the login user. Administrator authorization is needed only
to install the reviewed files and keep the host directory administrator-owned;
never execute a user-writable private driver or formatter with sudo.

The development launcher uses a separately installed .NET runtime. This
staging directory alone does not provide a relocatable, offline package.
