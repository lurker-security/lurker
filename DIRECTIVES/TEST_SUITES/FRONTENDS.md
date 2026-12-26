# Installed CLI

Run these cases on each host with its installed package. Use a fresh login account or a private test home.
Use the OS default file container for the storage cases. Supply a test password through the normal input mechanism.

| ID | Action | Pass condition |
| --- | --- | --- |
| S01 | Run `lurker --help`. Run an unknown subcommand. | Help exits zero and lists all 25 actions in the frozen CLI catalog. The unknown subcommand exits 1 and identifies the unknown action. Neither command changes storage. |
| S03 | Use the installed CLI to create, mount, write, close and reopen the default file container. | The native backend matches the OS default. The login user reads the original bytes after reopen. The final close releases only the test resources. |
| S08 | Create a keyfile with `generateKeyFile`. Run `generatePassphrase` through a private capture. | Require a private 32-byte file and 43 unpadded URL-safe Base64 characters that decode to 32 bytes. Check a single digit, 16 characters from all five sets and 4,096 URL-safe characters. A second create must report the existing keyfile, exit 1 and preserve the original. Discard secret output. |
| A01 | Use a separate case for each of the 25 CLI actions. Verify that `mount` and `unmount` follow the same argument rules as `open` and `close`. Check help, option syntax, required methods, missing operands, passphrase limits and refusal messages. | Match fixed text, exit codes and the absence of new files. Check the action list and version. |
| A02 | Check session output, age benchmark, recipients, key pairs, signatures, Scramble and Shred. | Check the returned data and file changes for each variant. Use only a private sample for each destructive action. |

See the [case inventory](../../docs/qa/TEST_CASES.html) for complete keys and applicable platforms.
Use the [storage procedure](STORAGE_FRONTENDS.md) for S03.
The scripted S08 capture checks the passphrase format in memory. Publish only the Boolean result.
Keep keyfile bytes in memory for the preservation check. Do not publish a credential value or its digest.

Use the default privileged LUKS2 route on Linux, Apple image on macOS, GELI on FreeBSD and CGD on NetBSD.
Use softraid CRYPTO on OpenBSD and LUKS1 on DragonFly BSD.
For S03, verify the native mount identity before the first write.

The [standalone scripts](SCRIPT_MAPPING.md) run separately.

## DragonFly CLI inventory

Use the native DragonFly storage observer for S01.
Record the mount table, kernel disk list, loaded kernel modules, each vnode lease, and device mapper availability.
Query every existing `vnN` device separately. Do not use a bulk vnode listing as proof of complete coverage.
Use `dmsetup ls` for names and device numbers. Never read a mapper table that can contain encryption keys.
Treat an absent mapper as observed only when its control node and driver are absent and the native query gives the exact missing-control result.
A loaded driver without an observable control node blocks the initial inventory check.
Compare the two complete inventories around the help and unknown-subcommand commands.
An absent mapper in this smoke check gives no encryption or filesystem capability credit.
