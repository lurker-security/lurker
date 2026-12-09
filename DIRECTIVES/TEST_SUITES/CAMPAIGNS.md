# Separate qualification campaigns

Select these independently of the ordinary eleven-host round. Use the installed candidate and a disposable fixture for each method. Record the original committed bytes, requested operation, observed status, recovery method and final bytes.

| Campaign | Procedure and acceptance |
| --- | --- |
| Full backing store and I/O faults | On supported disposable fixtures run `scripts/test-folder-fault.py`. Verify the exact outcome of write, fsync and close, preserved file prefixes and committed data after reopen. Record any failed worker exit. Exclude DragonFly full-storage workloads. |
| Abrupt power loss | The administrator supplies an isolated disposable host and the external power cut. The suite writes and commits test data on that host, then verifies the data after restart. Record ordinary reopen and any copied-image repair separately. In the project lab, the administrator can use the [disposable guest procedure](POWER_LOSS.md) to prepare, power off, and restart a verified copy. Keep the primary guest intact. |
| Browser profile | On supported Linux and BSD fixtures run the installed CLI with `scripts/test-backends.py --firefox` or OpenBSD RAID1C's `scripts/test-openbsd-raid1c.py --owner-user --firefox`, supplying the browser path. As the invoking user write a generated value from a loopback page, close and reopen the vault, then read it in a second Firefox process. |
| Release signature | Use a disposable signing identity. Verify the signed full inventory and a single downloaded artifact. Alter a copy of the inventory and a copy of an artifact independently and require rejection. On OpenBSD verify that an unenrolled signer is rejected, the enrolled intact package is accepted, and a modified copy fails native verification. |
| OpenBSD RAID1C descriptor | Remove only the descriptor on a closed fixture. Auto must refuse without changing either member. Reopen with explicit membership, restore the private descriptor, then verify Auto and both payload reads. |
| macOS Cryptomator mountpoint | On unexpected FSKit detach require plaintext writes to the underlying directory to fail. Verify explicit recovery preserves a replacement and restores permissions only on the verified original. Use `scripts/test-cryptomator-fence.py`. |
