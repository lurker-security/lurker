# Experimental Linux UFS2 driver and formatter

Setup omits this writer. Use [disposable images](../../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).
Before packaging, check patch origins and preserve the BSD notice in
`LICENSE.fuse-ufs`.

Upstream: https://github.com/realchonk/fuse-ufs

Use the verified fuse-ufs checkout from the
[release inputs](../../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs).
`retained-prerequisites.patch` supplies NOREPLACE, file and directory
barriers and readdir continuation. Apply it before the fragment fix.
Build with Rust and FUSE3 development files.

```sh
patch --batch --fuzz=0 -p1 < /path/to/checkout/lurker/native/linux/ufs2/retained-prerequisites.patch
patch --batch --fuzz=0 -p1 < /path/to/checkout/lurker/native/linux/ufs2/fragment-boundary.patch
cargo check -p rufs -p fuse-ufs --no-default-features -F Linux --locked --offline
cargo test -p rufs --lib --locked --offline
cargo build --release -p fuse-ufs --no-default-features -F Linux --locked --offline
```

For a packaged experiment, verify the installed program and digest in
an administrator-controlled location. Drain mounts before replacement.

## Native UFS formatter

Prefer a packaged `makefs-freebsd`. The [formatter recipe](../../../../tools/environment/src/lurker_lab/environment/linux_ufs_formatter.py)
can build the upstream Linux port of FreeBSD makefs and check UFS1 and
UFS2 superblock magic on temporary images. If Lurker supplies it, include
the sources and license and deliver the verified executable with the release.
A formatter alone cannot establish writable kernel support.

https://github.com/kusumi/makefs
