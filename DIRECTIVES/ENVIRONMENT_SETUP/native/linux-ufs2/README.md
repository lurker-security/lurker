# Linux UFS2 userspace prerequisite correction

This patch applies to the external BSD-2-Clause fuse-ufs/rufs userspace driver.
It changes no kernel, embedded kernel, ABI, filesystem format or encryption
profile. Filesystem drivers remain external host prerequisites and are not
bundled in the Lurker package. `LICENSE.fuse-ufs` preserves the upstream BSD
notice for the separately retained driver artifact.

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

Install the verified driver as /usr/local/bin/fuse-ufs from administrator-owned staging. Record the original binary and digest, drain mounts before replacement, and validate the native driver on each distribution.

## Native UFS formatter

`lurker-env` verifies that the protected `makefs-freebsd` can create both UFS1 and UFS2 images. The login user creates two temporary regular-file images and reads their superblock magic. The setup receipt records the formatter path, SHA-256 digest, and supported formats.

If the system paths contain no formatter, `lurker-env apply` builds the Linux port of FreeBSD makefs. It uses upstream revision `607449619ef5f85b6a2b282e16182e342fdebeaa` and archive SHA-256 `4e043a71825599d678166412873e4f853d3ff5777b991a4a686db271dcb44cc1`. The build uses GNU make, a native C compiler, and OpenSSL development files. It sets `USE_HAMMER2=0 USE_EXFAT=0` and supplies the upstream copyright file with the executable. The setup tool verifies the build before it installs the executable at `/usr/local/bin/makefs-freebsd` through protected administrator staging.

The administrator can supply a formatter in a protected system path. Setup verifies that copy and preserves it. An unavailable formatter blocks the UFS creation cases that need it.

https://github.com/kusumi/makefs/tree/607449619ef5f85b6a2b282e16182e342fdebeaa
