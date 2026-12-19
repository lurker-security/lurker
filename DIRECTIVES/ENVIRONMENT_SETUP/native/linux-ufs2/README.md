# Experimental Linux UFS2 driver and formatter

The current Setup worker does not install these components. This
maintainer recipe records inputs for the userspace driver. Reassess the
upstream code and patch provenance before packaging. Apply the
[delivery rules](../../../SPECS/DEVELOPMENT.md#delivery-of-patches-and-extensions)
to the driver and formatter. Preserve the BSD notice in `LICENSE.fuse-ufs`.
Use disposable images and observe the [write limitations](../../../SPECS/CATALOGS/FILESYSTEMS.md#experimental-paths).

Upstream: https://github.com/realchonk/fuse-ufs

Base upstream pin: `ee5c4a447da98220a11edb69a225d51379afc4fb`.
The Ubuntu retained prerequisite source is
`51f0f3cc5c1c68b2b1e93d23cfdd6e0d720c841f`, with the already reviewed
NOREPLACE, file/directory barriers and readdir continuation patches. The
retained-prerequisites.patch is the exact seven-file source diff from the public
upstream pin to that local prerequisite pin; it makes the build reproducible
without fetching an unpublished commit. The correction applies to either source because `rufs/src/ufs/balloc.rs` is identical
(SHA256 `917fc29e0abb2c761e90877978c06e65b1f6c46671bee13f95a4f3a084e89c53`).

Reproducible source build, using existing Rust and FUSE3 development prerequisites:

```sh
git checkout ee5c4a447da98220a11edb69a225d51379afc4fb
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
