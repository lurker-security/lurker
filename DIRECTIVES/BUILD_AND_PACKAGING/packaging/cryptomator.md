# Packaging the private Cryptomator runtime

Build with JDK 25 or later and Maven (build prerequisites only). The JDK needs
`jmods` or JEP 493 runtime-image linking support; an IDE runtime may lack both:

```sh
python tools/lurker-build/src/backends/build-cryptomator.py --java-home /path/to/jdk25 --maven /path/to/mvn
```

On FreeBSD supply `--source-cache` with the verified native provider sources.
The [DragonFly provider](../../SPECS/CATALOGS/FOLDERS.md#experimental-dragonfly-bsd-paths)
remains inactive. Its build dependencies are outside the stable profile.

The result contains its own reduced Java runtime. Ship the entire `cryptomator`
directory without rearranging `mods` or `runtime`; no installed Java or
Cryptomator application is required. Linux libfuse3/fusermount3 and macOS FUSE-T
remain external OS prerequisites. On macOS 26 or later the helper selects the
upstream FUSE-T provider with explicit `backend=fskit`; there is no SMB, NFS or
macFUSE fallback. Install FUSE-T with FSKit support separately, open
`/Applications/fuse-t.app`, and enable its file-system extension in System
Settings > General > Login Items & Extensions > File System Extensions.
Build separately on each target OS/architecture. The manifest binds the native
provider, runtime, transport and minimum OS alongside the helper source hashes.
[`dependencies.lock.json`](../../../lurker/native/folder/cryptomator/dependencies.lock.json)
records each shipped Maven artifact and its SHA-256. Update the lock when
dependencies change. The builder rejects missing, added or modified JARs.
It records helper and runtime digests, toolchain and source references in
`manifest.json`. Maven itself and
the build JDK must be obtained and verified separately. Do not treat Maven's
transport checksums or a successful build as a security audit.
