# Private Cryptomator backend

This independently licensed helper uses Cryptomator CryptoFS 2.8.0 and FUSE-NIO
5.1.0. It implements protocol 1: `init EXISTING_EMPTY_DIRECTORY`,
`mount VAULT MOUNTPOINT`, `--version`, and `--capabilities`.
Initialization and mount consume one nonempty UTF-8 password line on stdin.
There is no password argument/environment option, WebDAV fallback, or runtime
download. The process stays in the foreground after mounting. Lurker must verify
and gracefully unmount its recorded mount before terminating this process.
Shutdown never calls the providers' forced-unmount interface.

The FreeBSD candidate instead requires private `--managed-close SESSION_DIR`.
A second stdin line supplies a random 256-bit token; it never appears in argv
or diagnostics. `LFMC1` uses a caller-owned mode-0600 Unix socket in the existing
mode-0700 session directory, native peer credentials, fresh request nonces and
PID-bound replies. Before a mount attempt, a failed unlock or provider setup
emits a single `unlock-failed` or `prepare-failed` status only after the helper
releases any CryptoFS instance and stops its listener. The helper exits with
code 1. A failed mount attempt or close retains the builder, adapter, CryptoFS,
listener and JVM. Only a provider-proven terminal busy refusal permits a later
explicit retry. Successful close disposes the provider before CryptoFS, delivers
the bound socket acknowledgment, then emits stdout's close acknowledgment and
exits normally. The supervisor must independently confirm exit zero. No SIGTERM
or generic OS-unmount fallback participates in this candidate flow. Native
provider/mounted qualification and Rust-core admission remain separate gates.
The private runtime includes `jdk.net`; unsupported native peer credentials
must fail closed.

FUSE-NIO 5.1.0 is required for registered `fsync` support. Version 5.0.5 implemented
the method but disabled its registration; daemon SIGKILL testing exposed lost
SQLite WAL commits even after FULL commit and explicit file fsync. The native
regression test checks the adapter's actual registered operations. Normal close
tests alone cannot qualify durability. See the upstream fix:
https://github.com/cryptomator/fuse-nio-adapter/blob/5.1.0/CHANGELOG.md

The format profile is Cryptomator vault format 8, SIV-GCM (AES-SIV filenames,
AES-GCM contents), upstream scrypt masterkey protection, standard
`vault.cryptomator`/`masterkey.cryptomator` filenames, no implicit migration.
The product exposes one mount/unmount action, with writable access and no RO/RW
selector. Password storage is erased after unlock where the Java API permits; this does not promise that the JVM has no
temporary copies. Plaintext is accessible to processes running as the user while
mounted.

This Java helper and CryptoFS/FUSE-NIO are AGPL-3.0 works, distributed separately
from the GPL-3.0 Rust executables. The helper's complete source is included in the
image, along with AGPL text, runtime legal notices, dependency identities and
source URLs. Release distribution must also supply corresponding source and
required notices for every dependency and the JDK. Retain embedded jar license
resources and `runtime/legal`. The Java runtime's GPL/ClassPath exception and
third-party licenses do not replace the helper's AGPL obligations.

Upstream API/build references:

- https://github.com/cryptomator/cryptofs/tree/2.8.0
- https://github.com/cryptomator/fuse-nio-adapter/tree/5.1.0
- https://github.com/cryptomator/cli
- https://github.com/cryptomator/cryptolib
