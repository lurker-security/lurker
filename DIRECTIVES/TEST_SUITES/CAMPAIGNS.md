# Separate qualification campaigns

Select these independently of the ordinary eleven-host round. Use the installed candidate and a disposable fixture for each method. Record the original committed bytes, requested operation, observed status, recovery method and final bytes.

| Campaign | Procedure and acceptance |
| --- | --- |
| Full backing store and I/O faults | On supported disposable fixtures run `scripts/test-folder-fault.py`. Verify the exact outcome of write, fsync and close, preserved file prefixes and committed data after reopen. Record any failed worker exit. Exclude DragonFly full-storage workloads. |
| Abrupt power loss | Follow the [disposable guest procedure](POWER_LOSS.md) with `scripts/test-vm-powerloss.py` on an isolated disposable guest copy. Verify clone and backing identity, establish committed data, cut only the copy, reboot and read back. Record ordinary reopen and any copied-image repair separately. Preserve the primary guest. |
| Browser profile | On supported Linux and BSD fixtures run the installed CLI with `scripts/test-backends.py --firefox` or OpenBSD RAID1C's `scripts/test-openbsd-raid1c.py --owner-user --firefox`, supplying the browser path. As the invoking user write a generated value from a loopback page, close and reopen the vault, then read it in a second Firefox process. |
| Release signature | Use a disposable signing identity. Verify the signed full inventory and a single downloaded artifact. Alter a copy of the inventory and a copy of an artifact independently and require rejection. On OpenBSD verify that an unenrolled signer is rejected, the enrolled intact package is accepted, and a modified copy fails native verification. |
| FreeBSD GELI metadata | Back up the closed fixture's metadata. On a separate copy verify missing metadata prevents reopen. Restore the backup, verify byte identity, reject a wrong credential and verify the committed payload after reopen. |
| FreeBSD gocryptfs restart | With a stale journal after reboot, verify an occupied replacement mountpoint is preserved. Once vacant, explicit reconciliation archives the journal, reports the unconfirmed close and permits reopen. |
| NetBSD CGD interrupted create | Preserve an orphan parameter file and a foreign destination on collision. Reject recovery against a replaced staging inode. Verify publication order, release of owned resources and retry with the original identity. |
| OpenBSD RAID1C descriptor | Remove only the descriptor on a closed fixture. Auto must refuse without changing either member. Reopen with explicit membership, restore the private descriptor, then verify Auto and both payload reads. |
| macOS Cryptomator mountpoint | On unexpected FSKit detach require plaintext writes to the underlying directory to fail. Verify explicit recovery preserves a replacement and restores permissions only on the verified original. Use `scripts/test-cryptomator-fence.py`. |
