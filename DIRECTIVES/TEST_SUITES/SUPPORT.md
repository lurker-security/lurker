# Filesystem support qualification benchmark

Use the [support catalog](../SPECS/CATALOGS/README.md) for scope. Verify
that users can create encrypted storage, write to it and recover the same
bytes after normal close and reopen.

## Scope and prerequisites

- Check the installed package, driver and module on the assigned stable
  OS. Check Linux distributions separately. Repeat affected cases when
  an update changes a required capability or kernel interface.
- Keep inner filesystems and [directory backings](../SPECS/CATALOGS/FOLDERS.md#backing-filesystem-limits)
  separate. A missing dependency blocks only the cases that use it.
- Use disposable data for [experiments](FILESYSTEMS.md). Record the
  installation steps, access mode and limits. Respect upstream write
  warnings even after a pass.
- Verify [read-only imports](../SPECS/CATALOGS/FILESYSTEMS.md#access-rules)
  separately. Check readback, enforced write protection and unchanged media.

## Functional acceptance

1. Create the encrypted file or device and format its filesystem. For
   a directory vault, initialize it on a plain backing filesystem.
2. Authenticate and verify the writable mount, source, mount identity
   and caller. Create, read, rename and remove files and directories.
3. Write the fixed payload. Sync files and directories, close normally,
   reopen and compare hashes. Append data, add a file and repeat.
   Drain the filesystem before detaching encryption.
4. Check ownership and unrelated-user denial where supported. Record
   relevant journaling, copy-on-write and ACL observations.
5. Exercise the applicable busy, wrong-credential, duplicate, alias,
   overwrite, recovery and reboot cases. Keep database, full-storage,
   I/O fault and crash checks specific to the affected behavior.

Run file cases before assigned devices. Follow the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac)
and use the additional close and reopen checks there. Test the required
CLI and desktop paths. Compare suspected upstream failures with the same
unmodified upstream version under equivalent conditions.

## Evidence

Record the package, host, prerequisites, backend, filesystem, source
and role. Keep [evidence](EVIDENCE.md) for the expected and observed
results, commands, logs, hashes and cleanup. A repaired or forced close
cannot pass as normal close. Exclude a combination that loses or corrupts
data until a fix passes the affected checks.
