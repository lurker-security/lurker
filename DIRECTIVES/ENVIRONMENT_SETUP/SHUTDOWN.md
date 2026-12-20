# Opt-in session and shutdown close on Linux and BSD

Lurker installs no automatic login or shutdown hooks. Optional hooks follow
the [shutdown and reboot rule](../SPECS/CATALOGS/PLATFORMS.md#shutdown-and-reboot).
Never make power-off or reboot conditional on a successful close. Do not
ask for confirmation, prompt for credentials or request more shutdown time.

For a managed application session, call `close --timeout SECONDS` for vaults or
`unmount --timeout SECONDS` for directories after
its consumers stop. Use the same mount namespace while the vault source,
mount and native tools are available. For example, a Linux administrator
can close a native LUKS2 vault from a service stop script.

```sh
/usr/bin/lurker close --method luks2 --timeout 30 /srv/vaults/profile.img </dev/null
```

Use the explicit backend and the absolute path of the encrypted directory or
container file. Native hooks require existing administrator authority and an
administrator-owned CLI installation and vault source parent hierarchy. Run
login-user directory backends and Linux user-mode VeraCrypt as the account
that opened the vault, with its runtime directory available. Use manual
`unmount` for tagged mappings or physical devices.

The hook option `--timeout` limits how long the caller waits, in seconds.
For shutdown, export the same `LURKER_SHUTDOWN_DEADLINE` (Unix seconds)
to every call. Set it before the earlier of the OS deadline and two minutes
from shutdown start, leaving time for the OS to finish. Skip cleanup if the
remaining time is unknown. A shorter caller timeout still applies. Keep calls that wait for completion
out of the path that initiates or approves shutdown or reboot.
A busy filesystem returns the usual close error and remains mounted. Exit
status `124` means the normal close may still be running. The hook reports
its PID and leaves the drain running. During an active session, check the
mount and worker before retrying. Never hold up shutdown for a retry.

On Linux, an `ExecStop` job that kills leftover processes in its unit
cgroup can interrupt a worker after the hook returns `124`.
Late shutdown scripts may run after consumers, runtime directories or mounts
have already been torn down. Cleanup can therefore be incomplete.

On OpenBSD, an administrator can close a VeraCrypt vault after its consumers
stop while VeraCrypt can still service FFS writes. Use the absolute path of
the encrypted container under an administrator-controlled parent directory.

```sh
/usr/local/bin/lurker close --method veracrypt --timeout 30 \
    '/srv/vaults/profile.hc' </dev/null
```

OpenBSD runs `/etc/rc.shutdown` after stopping the configured package
services and before terminating the remaining processes. Never make
progress through this script depend on a vault closing successfully.
https://man.openbsd.org/OpenBSD-8.0/rc.shutdown.8
