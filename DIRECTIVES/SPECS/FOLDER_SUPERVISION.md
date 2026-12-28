# Directory backend close supervision

Directory mounts started by the CLI or desktop helper now keep a private monitor
running beside the selected backend. The frontend invokes its own executable in
an internal supervisor mode; the desktop still uses `lurker-helper`. Helper
capability `folder_supervision_protocol: 1` identifies this lifecycle.

The monitor records the engine's PID and birth identity before sending its
password over a private pipe. After the engine exits it drains both output pipes,
redacts the credential, bounds diagnostics, and atomically publishes a private
`backend-result.json` containing the actual exit code/signal. File and parent
folder fsync complete before the result is considered published. Passwords never
travel through argv, environment variables or a persisted request.

The OpenBSD CryFS port preserves setup failures that the bundled CLI can
otherwise report as success. An exception during setup returns a failure code.
A refused mount before FUSE initialization returns 26, following CryFS #570.
The port permanently restores the caller before reporting the refusal. A
failed privilege drop still stops the engine immediately. This adaptation
leaves post-initialization FUSE shutdown and CryFS integrity checks unchanged.
Verify early refusal and normal close on OpenBSD after each engine upgrade.

For OpenBSD CryFS the supervisor saves only a recognized failure stage and
numeric errno in the diagnostic field. On early exit Lurker reads that record
before removing an unused journal. It labels the supervisor separately from
the engine exit or signal, including engine exit zero without a mount.
Missing fields remain unknown or unavailable. An errno observed on return
from FUSE can reflect cleanup and does not identify the failed syscall.
Backend output, paths and exception text stay out of the startup message.

On FreeBSD the Cryptomator control socket can close while Open waits for
the vault to unlock. Open keeps checking the supervisor until the startup
deadline. It reports a failed unlock or provider setup and removes only its
own journal when the adapter confirms rollback before a mount attempt, the
worker exits with code 1 and the supervisor exits successfully. Both processes
must be gone, the socket must refuse connections, the source must be unchanged
and the original empty mountpoint must be visible. Any mount evidence,
missing confirmation or uncertain identity preserves the journal.

Unmount first verifies the recorded source, mount and process identities. A busy
mount or live backend preserves its active session. A normal close requires an
actual successful engine exit. The Cryptomator helper additionally emits a
`closed` acknowledgement only after both mount and CryptoFS resources close;
SIGTERM's expected JVM exit code alone cannot prove that its shutdown hook
succeeded. Both resources are attempted even when one fails.

Once a mount is detached and its backend/monitor are conclusively dead, a failed
or unavailable exit result produces a nonzero CLI/helper result. Lurker
reports the failure to the caller and removes the private runtime files.
A busy close keeps the state needed for retry.

If the monitor cannot confirm a clean close of a writable FreeBSD CryFS
session, the error also warns that [synced changes may be missing](CATALOGS/FOLDERS.md#backing-filesystem-limits).
The warning preserves the original exit or signal details.

On FreeBSD, a live Cryptomator JVM always uses managed close. If a mounted
JVM dies, Lurker requires a recorded signal or nonzero exit without a close
acknowledgement, the original boot, both recorded processes gone and an
unchanged journal and encrypted directory. The cached mount table must show
one writable FUSE mount matching the login user, FSID, source nonce and
mountpoint. Lurker requests ordinary unmount by FSID only. It checks the
table again before inspecting the original underlying directory. Busy or
uncertain release preserves the journal. Confirmed cleanup removes the
journal and reports the abnormal exit as a failure.

See the [worker loss and recovery checks](../TEST_SUITES/REGRESSION.md).
