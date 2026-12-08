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

## CLI frontend admission

Use `CliStorageFrontend` for the S03 command interface.
Require the exact frozen recipe, assigned native login user, original lock identity, and admitted installed CLI.
Keep the original package state, image path, mountpoint, and encrypted source identity through the case.
Check package bytes and administrator ownership before each command.
Refuse a command until all preceding native and payload assertions have completed.
Send credentials only through `Case.private_terminal_operation()`. Withhold all native terminal output.
Normal close must carry no credential or Linux loop source claim.

Use `linux_prompt_context()` for Linux create and open commands.
Do not use arbitrary prompt patterns or regular expressions.
Create has three prompts: format, verification, and initialization open.
Bind the staged filename to the exact image parent, image name, original CLI PID, and publication suffix.
Require a private caller-owned regular file with one link and the fixed 512 MiB length.
Bind its original device and inode at the first prompt. Check it again at each later prompt and before each input.

Open has one cryptsetup prompt for a whole loop device.
Use `LinuxPromptAuthority` to read its kernel backing identity before accepting that prompt.
Use protected OS Python with isolated startup and frozen standard-library code. Do not import the SDK as root.
Require the original machine lock, image device and inode, complete image extent, and consistent native access flags.
Require writable access and the native autoclear flag before input.
Complete lifecycle admission must also verify the original lease process and session.
Reject a partition alias, different source, changed boot, partial extent, or missing proof.
The observer must not change a device or publish native name buffers, legacy key fields, or image content.
This loop proof does not establish the encrypted mapper, filesystem, or complete mounted source chain.

Use `observe_linux_storage()` for the default mounted Linux source chain.
Match the held mount identity before and after observation.
Read the native Btrfs filesystem and device UUIDs through FS_INFO and DEV_INFO.
Require one fresh filesystem device. Match its complete byte length to the writable mapper.
Do not use the mountinfo device number as the mapper device number. Btrfs can report an anonymous device.
Match the mapper UUID and single loop dependency to the original image device and inode.
Match the mapper's LUKS2 UUID to the primary image header UUID.
Read sysfs and bounded native metadata. Do not read device-mapper tables or publish key material.
Permit backing-file timestamp changes during admitted mounted I/O. Preserve all source identity and extent checks.
The primary-header probe establishes format and UUID identity only.
Complete checksum, cipher, key size, and KDF admission remain separate requirements.
Original product lease-process and session admission also remain required.

Use the declared Passphrase and Confirm passphrase literals on BSD and macOS.
Keep the physical Mac's happy-only policy.
Reject sudo, doas, and polkit prompts before any credential input on every host.
Recheck hidden terminal echo and source identity immediately before input.
Check new terminal output after a kernel proof. Do not send a credential after a proof deadline.

Keep the original PTY open until the original child is terminal and all original output descriptors reach EOF.
An exited parent can leave a detached descendant with an open descriptor.
Retain the original loop-proof process and guardian if an inspection exceeds its deadline.
Do not signal, restart, or close a live process's terminal because its observation timed out.
Keep the first result immutable. Publish eventual completion separately.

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
Run `test_storage_cli_frontend.py`, `test_storage_prompts.py`, and `test_storage_terminal.py` for CLI ordering and private native prompt controls.
Run `test_storage_prompt_authority.py` and `test_linux_loop_identity.py` for proof transport and kernel identity controls.
Run `test_linux_loop_identity_native.py` on the six assigned Linux VMs for actual disposable loop observations and ordinary release.
The native loop controls use three new sparse images per host. They test writable and read-only access, foreign source refusal, and original ownership.
Keep the original lock if admission, process completion, or release remains uncertain.
Run `test_terminal.py` for original PTY and detached descriptor ownership.
These controls use inert protocol programs and native test attachments. They do not supply installed-product qualification evidence.

Run `test_linux_storage_native.py` on the six assigned Linux VMs with all four pinned public inputs.
Verify the ioctl constants, structure sizes, and path offset against that host's native headers before fixture creation.
The frozen OS-Python controller creates one new sparse 512 MiB image with native LUKS2 and Btrfs.
Use the fixed AES profile and private credential pipes. Withhold native command output.
Set TMPDIR to each native command's private operation directory. Keep compiler scratch files there.
Journal each original PID and UTC birth before its execution gate opens.
Preserve the first deadline observation. Wait for the original command without a signal or restart.
Run all 55 payload and namespace actions as the assigned login user across two normal reopens.
Keep each action receipt and each native source-chain observation.
Refuse foreign owners, image identities, loop selections, and nonexact mounts through the read-only observer.
Before retirement, prove ordinary unmount, mapper close, original loop release, and absence of source references.
Keep the fixture and lock if any command, identity, or retirement observation remains uncertain.
These encrypted fixtures test the harness and native adapters. They do not invoke Lurker or satisfy B05 admission.

The command constructors, recipes, private channels, case API, both frontends, and default Linux source-chain identity are implemented.
The independent native Linux encrypted fixture controller is also implemented.
Complete create-profile and product lease admission, application fixture orchestration, other OS source chains, and installed-product execution remain required.
Do not register S03 or S04 as executable case operations until all required native adapters exist.
Keep the fixed pilot unchanged and the full qualification catalog incomplete until coverage is complete.

Native interface reference: https://btrfs.readthedocs.io/en/latest/btrfs-ioctl.html
