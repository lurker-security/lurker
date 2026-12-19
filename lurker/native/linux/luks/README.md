# Linux LUKS file provider

`lurker-luks` is a private login-user executable for x86-64 Linux. The Rust
adapter in [userspace/luks.rs](../../../crates/lurker-core/src/userspace/luks.rs)
expects `lurker-luks-2` from `--lurker-userspace-version`. It supplies a pinned
file identity, a private FUSE mountpoint and a binary credential on stdin.
The worker loads a sealed copy of the encrypted header with cryptsetup,
uses its storage backend for sector I/O and holds the source lock until close.
It never activates a device mapper. New headers use the host's `cryptsetup`.

The worker requires 4 KiB pages, Landlock ABI 3 or later, seccomp, access to
`/dev/fuse`, `fusermount3` and enough lockable memory for a 256 KiB secure pool
and the credential. Filesystem mounting also requires protocol 5 `lurker-fs`.
Keep this worker unprivileged, without file capabilities or set-ID bits.

## Building the private library and worker

Use a clean, verified cryptsetup 2.8.9 source tree. The patch depends on that
release's internal API. Keep the patched library local to the worker.
The source archive and detached signature are in
https://www.kernel.org/pub/linux/utils/cryptsetup/v2.8/

- `cryptsetup-2.8.9.tar.xz` SHA-256 is `8667085a4f59174928948b501b4a2a68f7f1cce1cfe46170b8f40fa6534742b3`.
- Verify `cryptsetup-2.8.9.tar.sign` against the uncompressed tar with release
  signer `2A2918243FDE46648D0686F9D9B0577BD93E98FC` before extraction.

Set `provider` to the absolute path of this directory and run the following
inside the extracted source tree with the development libraries listed in
the `pkg-config` call.

```sh
patch --batch --forward --fuzz=0 -p1 < "$provider/cryptsetup.patch"
export CFLAGS="-O2 -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIE -ffunction-sections -fdata-sections"
./configure --enable-option-checking=fatal --with-crypto_backend=gcrypt \
  --disable-kernel_crypto --enable-libargon2 --disable-gcrypt-argon2 \
  --disable-keyring --disable-external-tokens --disable-ssh-token \
  --disable-luks2-reencryption --disable-udev --disable-hw-opal \
  --disable-blkid --disable-nls --disable-asciidoc --disable-cryptsetup \
  --disable-veritysetup --disable-integritysetup --enable-static --disable-shared
make libcryptsetup.la
make -C tests vectors-test
tests/vectors-test
cc $CFLAGS -pie -Wl,--gc-sections,-z,relro,-z,now,-z,noexecstack \
  -Wall -Wextra -Werror -I. -Ilib -I"$provider" -pthread \
  "$provider/main.c" "$provider/storage.c" .libs/libcryptsetup.a \
  $(pkg-config --cflags --libs libgcrypt libargon2 json-c uuid devmapper fuse3) \
  -Wl,--no-as-needed -lgcc_s -o lurker-luks
./lurker-luks --lurker-userspace-version
```

Run as a login user. Keep the worker in `backends/` beside the Lurker
executable or in `/usr/lib/lurker/backends/`. A local development run can set
`LURKER_USERSPACE_DIR` to its directory and `LURKER_FILESYSTEM_HELPER` to
the separate filesystem helper. A missing or incompatible provider disables
this route. Privileged LUKS remains independent of it.
