# Installed storage frontend contract

Use this contract for S03 and S04 with FRONTENDS.md and STORAGE.md.
Keep command construction, private transport, native admission, and mounted observations separate.

## Frozen cases

Use `storage_smoke_recipe()` for both frontends on all eleven hosts.
Each case requires its host's B05 package admission.
The case key includes the native backend, default filesystem, file source, credential, cipher, and frontend.
Use the physical Mac's explicit happy-only variant.

Use a new regular file with the fixed 0.5 GiB size request.
Linux uses LUKS2 and Btrfs. FreeBSD uses GELI and UFS2. NetBSD uses CGD and FFSv2.
OpenBSD uses CRYPTO and FFSv2. DragonFly uses LUKS1 and native UFS. macOS uses Apple image encryption and APFS.
For Apple images, verify native logical image geometry. Do not require the encoded UDIF file length to equal its logical size.
Use the fixed input identities from FIXTURES.md. Generate the test passphrase from 32 random bytes in URL-safe form.
Keep the passphrase in memory. Do not put it, its digest, or a serialized helper request in evidence.

CLI create must omit the type, cipher, and filesystem options to exercise the defaults.
Helper create must select the frozen native backend and AES profile in its required API fields.
Open the first mount with the explicit native type. Use Auto for both reopens and normal closes.
Do not add force, a read-only selector, a keyfile, a tag, or a mirror member to these cases.

Use this fixed command order:

1. Create the encrypted file.
2. Open for the write phase.
3. Run the 14 write actions and 14 namespace actions. Close normally.
4. Reopen and run the 18 append actions. Close normally.
5. Reopen and run the 9 verification actions. Close normally.

Verify the original installed package again before every command.
Require independent backend and source-chain admission after create and each open.
Require the native mounted identity, assigned payload caller, and writable access before mounted I/O.
Import every mounted action as its own assertion. A successful script exit or helper response is insufficient.
Require original process completion and release of owned native resources after each close.
Restore the initial native inventory. Remove private files only after verified ordinary release.

## Private helper input

Use `Case.private_json_operation()` for S04 create, mount, and unmount requests.
Use `storage_helper_request()` to construct the body in memory.
Do not send a credential through the general command `control_input` interface.
Use `Case.cleanup_private_json_operation()` only for a declared, ordinary, credential-free unmount.
Retained processes prohibit cleanup. A failed assertion does not authorize a different or forced close.

The private JSON guardian receives the request through its private control pipe.
It opens a separate anonymous stdin pipe for the helper. Helper stdin must not be a terminal.
Save the original guardian and child PID, UTC native birth, and execution intent before opening the child gate.
Keep stdout and stderr in bounded memory buffers. Never create a raw input, stdout, stderr, or transcript file.
The public log contains only the fixed withholding notice.

Decode one bounded `OperationResponse`. Reject duplicate keys, unknown fields, invalid types, and unknown log levels.
Publish only response validity, `ok`, error absence, log entry count, empty-stderr status, and credential exposure status.
Do not publish log messages or error text. Detect credentials in raw bytes and decoded JSON text.
Reject a credential in a public argument, environment value, or operation path before dispatch.

The launcher admits only the fixed observation schema and the original guardian and child identities.
An extra response field cannot become published evidence.
Reap the original child and confirm the guardian's successful exit before reporting an unretained completion.
Keep draining original pipes after an observation deadline without writing late output.
Complete only the original bounded input. Do not restart the helper or change the request.
A late success cannot replace the first timeout or protocol failure.
An exited helper can leave an output pipe open in a descendant. Keep the guardian until all original output pipes reach EOF.

## Helper frontend admission

Use `HelperStorageFrontend` for the S04 command interface.
Require the exact frozen recipe, assigned login UID, native OS, admitted installed CLI, and admitted installed helper.
Require the frozen capability response before credential submission.
Keep the original package state and image/mountpoint paths bound through the whole case.
Check package bytes and administrator ownership before each request.
Refuse a command until all preceding native and payload assertions have completed.
Keep cleanup unknown when a storage command starts. The lifecycle adapter must prove final release.

## Controls and remaining integration

Run `test_storage_commands.py`, `test_storage_recipe.py`, and `test_storage_helper_frontend.py` for frozen command and ordering controls.
Run `test_helper_response.py`, `test_private_json.py`, and `test_case_private_json.py` for private transport and case ownership controls.
The private-pipe controls use inert protocol programs. They do not supply product qualification evidence.

The command constructors, recipes, private pipe channel, case API, and S04 frontend interface are implemented.
Native encrypted-source admission, owned regular-file fixtures, lifecycle orchestration, and installed-product execution remain required.
The S03 Linux terminal adapter also needs the frozen cryptsetup prompt policy.
Linux create has format, verification, and initialization-open prompts. Its native staging path is not a fixed literal.
Do not relax authorization-prompt refusal to accept these prompts.
Do not register S03 or S04 as executable case operations until all required native adapters exist.
Keep the fixed pilot unchanged and the full qualification catalog incomplete until coverage is complete.
