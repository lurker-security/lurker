# Installed helper smoke contract

## Scope and admission

Use this contract for S02 in FRONTENDS.md.
Use `helper_smoke_recipe()` to freeze the host key, native OS, protocol fields, policy, and ordered assertions.
Use the helper from the verified installation as the assigned login user. B05 verifies the installation in a build pilot. For a saved candidate, apply the [installed-case prerequisite](PLAN.md#dependencies-and-limits).
Use a new private home and temporary directory. Remove build and development overrides from the environment.
Resolve the helper beside the CLI in the verified package layout. Do not search PATH.
Require an executable regular-file entry and its digest in the admitted package inventory.
Verify the complete installed package before execution and after the protocol checks.

## Fixed commands and responses

Run `lurker-helper capabilities` without a readiness option.
Require completion and exit 0 within 30 seconds.
Read no more than 65,537 output bytes. The JSON limit is 65,536 bytes.
Reject invalid UTF-8, duplicate keys, non-finite numbers, trailing data, and a response that is not an object.
Require every field in the frozen native profile. Reject added or missing fields and incorrect types.
A Boolean cannot replace an integer protocol number.
Require protocol 3, directory supervision protocol 1, and keyfile authentication.
Match native listing and the Linux, Apple, FreeBSD, OpenBSD, and DragonFly fields to the selected OS.
Require null readiness and readiness-error fields. This command must not request a backend readiness probe.

On each VM, send the public bytes `{invalid` and a newline to `lurker-helper run` through stdin.
Do not send an action, a path, or a credential in this request.
Require completion and exit 0. Decode the bounded JSON response independently of that exit.
Require `ok=false`, a nonempty decode error, and one error log with the same message.
Require the fixed diagnostic prefix `Failed to decode helper request: `.
A successful operation response, an authorization error, or a different diagnostic fails this assertion.

On the physical Mac, run only the capability command.
Use the `happy-only` key and the `excluded-physical-mac` invalid-request policy.
Do not emit an invalid-request assertion or claim evidence for that excluded check.
Reject a recipe that changes this policy before package admission or execution.

## Native inventory and ownership

Use `storage_inventory.py` to select the existing native storage observer.
On Linux, compare the mount namespace, mount table, and block-device identities.
On FreeBSD, compare the mount table and complete GEOM topology.
On DragonFly, compare mounts, disks, modules, individual vnode leases, and mapper availability.
On NetBSD and OpenBSD, use the complete device observations required by their smoke adapters.
On macOS, use the read-only disk and attached-image observer.
A missing initial inventory blocks S02 before a helper command starts.

After a helper command starts, obtain the final inventory even if a protocol assertion fails.
Use the declared cleanup interface for this observation. Keep the original failed assertion as the result.
Require equal native inventories and the same empty private home and temporary-directory inodes.
Do not follow a replacement link or remove unexpected private state.
A changed or unavailable final inventory retains the case and its machine lock.
A live or timed-out command retains its original process and lock. Do not start another command or cleanup observation.
Keep the original command journals and immutable receipt. Do not replace a failed receipt with a later success.

## Tool controls and implementation state

Run `test_helper_protocol.py`, `test_helper_recipe.py`, `test_installed_helper.py`, and `test_storage_inventory.py`.
Run `test_helper_smoke.py` for passing receipts, malformed responses, policy refusal, timeout retention, and failed cleanup.
Run `test_helper_smoke_native.py` only on an assigned VM with noninteractive sudo.
Set `LURKER_LAB_ISOLATION_HOST` to an absolute JSON file with the current identity from the read-only SSH identity probe.
The native control acquires the shared host lock. It uses real storage observers and an inert helper fixture.
Require a passing fixture, rejection of wrong-OS capabilities, and rejection of an accepted invalid request.
Require clean final inventories before lock release. Keep the journals after completion.
This fixture supplies harness evidence. It supplies no B05 or installed Lurker qualification evidence.

The S02 adapter and operation are implemented. The fixed eight-case development pilot is unchanged.
The full qualification catalog remains incomplete. Obtain installed-product S02 receipts when B05 and that catalog permit execution.
