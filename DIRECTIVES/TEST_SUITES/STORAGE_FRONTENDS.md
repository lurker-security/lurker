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

For FreeBSD S03, run the installed CLI through the assigned `/usr/local/bin/sudo` with `-n --`.
For NetBSD S03, run the installed CLI through the assigned `/usr/pkg/bin/sudo` with the same options.
Verify the sudo executable and its ancestors are administrator-controlled before dispatch.
Use this invocation for create, open, normal close, and failure cleanup.
Keep the suite worker and mounted payload actions under the login user.
Do not send the generated storage passphrase to an authorization prompt.

Before FreeBSD fixture removal, require an empty native `fstat -m` scan with no diagnostic output.
If a scan reports only `fstat: kinfo_getfile(): No such process`, permit up to three read-only scans in total.
Require a new complete scan with no diagnostic output. Never accept the partial scan as release proof.
Do not retry a scan with a live reference, an unknown header, another diagnostic, or a failed exit.
Record each scan in the original action journal. Keep the existing MD, source identity, and lock checks.
Do not repeat a failed fixture action or clear its pending state to obtain a passing result.

Use `linux_prompt_context()` for Linux create and open commands.
For installed Linux commands, include the CLI and helper digests from the admitted package inventory.
Require both executable records before dispatch. Bind the terminal command to the fixed installed CLI path.
Do not use arbitrary prompt patterns or regular expressions.
Create has three prompts: format, verification, and initialization open.
Bind the staged filename to the exact image parent, image name, original CLI PID, and publication suffix.
Require a private caller-owned regular file with one link and the fixed 512 MiB length.
Bind its original device and inode at the first prompt. Check it again at each later prompt and before each input.

Open has one cryptsetup prompt. Its label can name the whole loop device or its original backing image.
Use `LinuxPromptAuthority` to read its kernel backing identity before accepting that prompt.
Use protected OS Python with isolated startup and frozen standard-library code. Do not import the SDK as root.
Require the original machine lock, image device and inode, complete image extent, and consistent native access flags.
Require writable access and the native autoclear flag before input.
For installed opens, use the original CLI PID with the installed lease observer.
Require the original CLI and helper executable paths, inodes, and package digests.
Join the helper's readable source descriptor and writable loop descriptor to that loop.
Require one bidirectional control peer with the original CLI. Match both native socket cookies.
Check the original births, credentials, sessions, and namespaces again before credential input.
Reject a partition alias, different source, changed boot, partial extent, or missing proof.
The observer must not change a device or publish native name buffers, legacy key fields, or image content.
This loop proof does not establish the encrypted mapper, filesystem, or complete mounted source chain.

For a backing-image label, require the exact assigned image path. Do not accept a path alias.
Use `observe_cli_source_lease()` to find candidates from an installed root helper's original source and loop descriptors.
Require the complete installed CLI, source, loop, and control-peer proof for one unique candidate.
A matching prompt filename or descriptor alone does not authorize password input.
Bind the original helper process handle before accepting the prompt. Repeat the fixed loop proof before input.
Do not discover a replacement helper or loop after this binding.

Use `observe_linux_storage()` for the default mounted Linux source chain.
Match the held mount identity before and after observation.
Read the native Btrfs filesystem and device UUIDs through FS_INFO and DEV_INFO.
Require one fresh filesystem device. Match its complete byte length to the writable mapper.
Do not use the mountinfo device number as the mapper device number. Btrfs can report an anonymous device.
Match the mapper UUID and single loop dependency to the original image device and inode.
Match the mapper's LUKS2 UUID to the primary image header UUID.
Read sysfs and bounded native metadata. Do not read device-mapper tables or publish key material.
Permit backing-file timestamp changes during admitted mounted I/O. Preserve all source identity and extent checks.
The primary-header identity probe establishes format and UUID identity only.
Also use `read_luks2_aes_profile()` for both complete metadata copies.
Verify each native checksum, header offset, sequence, UUID, JSON padding, and metadata consistency.
Require one AES-XTS 512-bit keyslot bound to one complete dynamic crypt segment.
Reject tokens, additional slots, persistent flags, reencryption requirements, and overlapping extents.
Require Argon2id and record its stored iteration, memory, and CPU costs.
The 1048576 KiB memory option is a maximum. Native calibration can select a lower value.
The 5000 ms iteration option is a calibration target. The header does not store that target.
Keep `invocation_policy_proven` false for header observations. Do not infer command options or random-source use from metadata.
Keep salts, verifier bytes, metadata checksums, and raw JSON in memory. Do not publish them or their digests.
These checks do not authenticate keyslot contents without the credential.

### Native create option observations

Use `observe_cli_create_invocation()` to observe the installed CLI's native crypto child.
Require the fixed installed CLI path and admitted package digest.
Resolve cryptsetup only from protected native system paths. Bind its executable inode and digest to the live process.
Use `linux_original_ancestry()` to join the crypto child to the original login CLI.
Limit the chain to 16 processes. Repeat every original birth, parent, credential, boot, and namespace observation.
Reject foreign, replaced, terminal, cyclic, or unrelated process chains.
Permit a caller-real/root-effective UID tuple only for an intermediate system sudo process.
Resolve the configured `/usr/bin/sudo` target. Require its protected canonical path, original executable inode, and stable metadata twice.
This rule includes protected system alternatives. It does not relax the caller or crypto endpoint roles.

Bind the publication stage to the original CLI PID, image parent, image name, and bounded suffix.
Hold and recheck its private source identity while reading the native invocation.
Read arguments only after native executable admission. Do not publish raw arguments or process command names.
Use `cryptsetup_create_policy()` to compare the declared option values.
Accept equivalent option order and the declared native aliases. Reject duplicate, conflicting, missing, and additional options.
For format and verification, require the fixed AES/LUKS2, Argon2id, memory maximum, calibration target, and urandom option.
Require interactive passphrase verification. Reject a keyfile or supplied-passphrase option.
For initialization, require an interactive writable LUKS open of the original stage and a Lurker mapper name.

The initial format prompt need not retain a source descriptor.
Treat observed source FD numbers as supporting metadata. Do not use them as a stable source lease.
The option observer can set its own `invocation_policy_proven` to true after complete admission.
Keep its `format_completion_proven` false. Options do not prove completed formatting or random bytes consumed.
Keep the header observer's `invocation_policy_proven` false. Preserve the option and header observations separately.

Use `LinuxCreatePromptAuthority` for installed Linux create contexts.
Use `native_storage_query()` for its frozen administrator programs and original inspection handles.
Keep the create action explicit. Do not substitute an open context to use the transport.
Bind the original installed CLI child, stage, source identity, and package digest through all three prompts.
Require the formatter to run as the assigned caller. Require the initializer to run as root.
At each new crypto role, observe its original birth, keep a pidfd, and repeat admission with a root witness for that exact handle.
Require the watcher to be the original CLI guardian. Keep the existing lease-helper witness root-only.
Recheck complete native policy immediately before every credential input.
Bind format and verification to the same original crypto birth and executable.
Require both a terminal formatter pidfd and root proof of original format absence before initialization.
Reject changed policy, ancestry, executable, stage, source, role, or prompt order before input.

After all three inputs, require original CLI reaping and PTY EOF before create retirement.
Call the fixed create-retirement observer once. Require original formatter and initializer absence independently.
A terminal pidfd does not prove reaping. Preserve present zombies and unavailable observations as resource uncertainty.
Keep the first failure and pending original identities. Drain original handles naturally without retrying the operation.
These guards are connected to the private terminal path.
Use the Linux S03 development run to verify installed-product execution.
Passing component controls give no installed-product qualification credit.
Select Linux S04 only with the connected private-helper lifetime checks.
Keep other native S04 adapters unavailable until their lifecycle checks are implemented.

Use `linux_crypt_target()` to prove that the original mapper has one complete active writable crypt target.
Use only DM_TABLE_STATUS with zero input flags. Require the INFO status payload to be empty.
Never select TABLE or IMA status. Never request a key-bearing device-mapper table.
Bind the returned name, UUID, device number, target extent, and event number to the original mapper.
Verify the ioctl constant and structure offsets against each host's native headers before encrypted controls.
Original product lease-process and session admission also remain required.

Use the declared Passphrase and Confirm passphrase literals on BSD and macOS.
Keep the physical Mac's happy-only policy.
Reject sudo, doas, and polkit prompts before any credential input on every host.
Recheck hidden terminal echo and source identity immediately before input.
Check new terminal output after a kernel proof. Do not send a credential after a proof deadline.

Keep the original PTY open until the original child is terminal and all original output descriptors reach EOF.
An exited parent can leave a detached descendant with an open descriptor.
Retain the original loop-proof process and guardian if an inspection exceeds its deadline.
Retain the original helper's kernel process handle until its terminal event.
After the original CLI is reaped and the PTY reaches EOF, call `LinuxPromptAuthority.finish()` once.
Require the previously witnessed helper to be kernel terminal before the absence query.
Use the fixed administrator observer to compare its original boot, PID, and start tick.
An absent or replaced PID proves original absence. A live process or an unreaped zombie does not.
Require this proof before a successful installed Linux open result.
Keep the fixture and lock if the proof is unavailable, negative, late, or invalid.
Record pending original identities separately from live process handles.
Wait for original inspection handles to finish naturally. Their later exit does not clear resource uncertainty in the first result.
Do not retry the absence query or replace an earlier protocol failure.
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

For Linux S04, pass `helper_admission` to both normal requests and ordinary cleanup closes.
Bind that context to the original machine lock and installed helper digest.
Require the fixed `/usr/lib/lurker/bin/lurker-helper run` command and the assigned login user.
Save the guardian and child kernel births before opening the execution gate.
Use `LinuxHelperInputAuthority` and `observe_helper_launch()` before writing any JSON input.
Require the original direct child, boot, namespaces, installed inode, package digest, and exact helper run role.
Allow a bounded wait for the original child to finish exec. That wait does not authorize input.

On admission refusal, close the original stdin pipe without writing the request.
Do not complete that denied input during final draining or exception handling.
Retain any original native inspector until natural completion. Preserve the first failed observation.
Require the fixed helper input proof to match the saved native births before accepting a successful private result.
This gate admits the original input recipient. It does not prove the later root workflow or source lease.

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

## Linux private-helper lease roles

Use `observe_helper_loop_lease()` for a live S04 open on the original caller-owned image.
Require the fixed installed helper path and its admitted package digest for all three roles.
The original caller process must execute `lurker-helper run` as the assigned login user.
The root workflow must execute `lurker-helper --as-root run` in that caller's original ancestry.
The distinct root lease process must be a direct child of that workflow.
Require its private root-owned socket under `/tmp/lurker-loop-0-<nonce>/control.sock`.
Do not apply the CLI socket's caller-ownership rule to this root workflow.

Read bounded role arguments only after installed executable admission.
Require one exact source descriptor, writable autoclear loop, and connected control peer through the native lease join.
Reject ambiguous matches. Repeat the executable, ancestry, endpoint, source, and peer observations.
After discovery, bind repeated requests to the same original root workflow.
Require the fixed root observer to hold two distinct kernel process handles for the workflow and lease process.
The original JSON guardian must retain that observer's original process and metadata pipes.
Repeat live admission with both root handle witnesses. A discovered process alone is insufficient.
Keep the existing login-guardian witness interface for its separate callers.

Use `observe_helper_process_absence()` only for the already-admitted original workflow and its lease child.
Check both original births independently with the existing root-only absence observer.
An exited lease child can remain present while its parent is alive. An absent lease child does not prove workflow retirement.
Require separate source and native-resource release before fixture deletion or lock release.

The persistent source-lease observer is connected to the private JSON guardian through `helper_open`.
The original caller's installed input admission is connected through `helper_admission`.
Require live observation, original handle retention, and retirement for every open.
Require an installed S04 receipt before registering another native OS adapter.
Do not infer a lease from expected KDF duration or infer process absence from a missed observation.
This open observer does not establish helper-create invocation policy or staged-file ownership.

Use `cryptsetup_helper_create_policy()` for the native options of a provided helper credential.
Require the fixed AES/LUKS2 profile, Argon2id settings, urandom option, and stdin credential option.
Require batch format without interactive confirmation. Initialization must select a writable LUKS open and a Lurker mapper name.
Publish fixed policy facts only. Do not publish native arguments, the stage path, or the mapper argument.
An stdin option does not prove the bytes consumed or successful formatting.

Use `observe_helper_create_invocation()` for one live create candidate.
Admit the original installed login helper, its root workflow, and the root native crypto process.
Require the crypto ancestry to include that exact root workflow and original caller.
Read the protected fixture journal. Require its original unbound preparation and unpublished image.
Bind the stage name to the root workflow PID and original private parent.
Require a root-owned 0600 regular stage with one link and 512 MiB length.
Repeat source identity, installed executable, ancestry, and native option checks.
Permit formatting timestamp changes while device, inode, length, ownership, mode, and link count stay fixed.
Before initialization, require the bound source and original formatter absence. An unreaped zombie remains present.
Keep `format_completion_proven` false. This candidate observer does not prove unique selection, complete lifetime, or completed create.
Run `test_linux_helper_crypto_policy.py` and `test_linux_helper_create_policy.py` for component controls.
These controls give no installed-product credit. Require connected discovery, original handles, and final retirement for S04.

Use `discover_helper_create_invocation()` to find a live create candidate.
Require one original installed root workflow below the admitted login helper.
Wait for a native crypto process in the original workflow ancestry before probing its stage.
The product fills the stage with random bytes before it starts cryptsetup.
A growing stage alone is not an invocation candidate. Find the stage only in the original protected source parent.
Require one stage and one native crypto process with the complete invocation policy proof.
Keep the selected workflow, source, and formatter birth for initialization.
An empty scan returns pending. It does not prove absence or completed create.
Reject ambiguous stages, workflows, and crypto processes. Do not hide a failed
native policy proof as pending. Run `test_linux_helper_create_discovery.py` for
these component controls. The persistent observer and private JSON connection
are implemented. Require a complete installed-case receipt for native acceptance.

Use `HelperCreateLifetime` for the persistent root observer's create sequence.
Keep separate witnessed process handles for the original root workflow,
formatter, and initializer. Repeat candidate admission after handle capture.
Require the formatter's kernel terminal event before initialization discovery.
Keep the original source and workflow. Keep an unwitnessed original handle if
admission fails, and wait for its natural completion. Do not signal it.
After the private JSON caller is reaped, check all three original roles for
kernel termination and original absence. A zombie remains present. Make one
retirement attempt. A later drain must not replace a failed observation.
This component proves invocation and process retirement only. Keep create
success unproven until the helper response, source publication, native format,
and complete case assertions pass. Run `test_linux_helper_create_lifetime.py`
for sequence controls. The create observer client is connected to private JSON.
The persistent open-lease connection is implemented. Require an installed S04 receipt on each assigned host.

Use `administrator_helper_create_observer_source()` for the fixed observer server.
Send only bounded original metadata and an absolute deadline through its pipe.
Require its ready frame before private helper input. Send the fixed finish frame
only after the original helper caller is reaped and its output pipes reach EOF.
Reject unknown fields, premature finish, early control EOF, and missed phases.
Keep a timeout or refusal as the first result. Publish later natural handle
completion as a separate eventual frame. Do not send credentials through this
observer channel. Run `test_linux_helper_create_observer.py` for pipe controls.
These controls use a scripted lifetime fixture and give no product acceptance
credit. Require an installed S04 receipt before registering another native OS adapter.

Use `HelperCreateObserverClient` for Linux S04 create. Keep the original
observer process, bounded metadata pipes, and launch journal. Execute only the
frozen observer with protected OS Python. Send no credential to this process.
Bind `helper_create` to the exact protected case image and frozen create body.
The private JSON guardian must admit the installed input recipient, then the
observer's original ready frame, before it writes any request byte.
Require the original helper caller to be reaped and both output pipes to reach
EOF before sending finish. Require valid native role, source, option, handle,
and absence records, observer exit zero, and observer pipe EOF.
Reject unknown fields and changed identities before publication. Keep an
unproven result and the original observer as retained resources. Drain original
processes naturally. Keep the first result unchanged after eventual completion.
For an observer refusal, retain only its bounded error class, function name, and line number in a separate diagnostic record.
Keep native error text, arguments, local variables, and credentials out of that record.

After create, match the published image's device and inode to the observed
root-owned stage. Require its assigned caller ownership, mode, link count, and
length. A different published inode cannot replace the observed stage.
The native header, helper response, and full storage assertions remain required.
Run `test_helper_create_facts.py`, `test_helper_create_client.py`, and
`test_private_json_create.py` for metadata and real-pipe controls. These controls
do not execute installed Lurker and give no S04 product acceptance credit.

Use `HelperOpenLifetime` for each Linux S04 open. Bind its request to the
protected fixture journal, original caller-owned image, and next closed phase.
Use `find_helper_source_lease()` while discovery is pending. An empty scan
proves neither completion nor absence. Capture the original root workflow and
lease child handles. Repeat the complete source, loop, installed executable,
ancestry, endpoint, and connected-peer checks after capture. A failed repeated
observation is a refusal. Do not return it to the pending state.

Use `administrator_helper_open_observer_source()` and `HelperOpenObserverClient`
for the fixed metadata pipe. The guardian must admit input delivery and original
observer readiness before sending the private mount request. Send finish only
after the original caller is reaped and both output pipes reach EOF. Require
both original root handles to be terminal and both original births to be absent.
A zombie remains present. Preserve the first refusal and retain original
processes until their natural completion. Do not signal those processes.

Keep credentials outside this observer channel. Bind `helper_open` to the exact
source, mountpoint, and write, append, or verify phase. Reject unknown evidence
fields before publication. Require distinct original handle witnesses and a
valid observer exit with pipe EOF. Keep `mounted_source_proven` false in the
observer record. Match its observed loop to the independently inspected mounted
source chain before payload access. Native payload, close, reopen, final release,
and inventory assertions remain required.

Run `test_linux_helper_open_lifetime.py`, `test_linux_helper_open_observer.py`,
`test_helper_open_facts.py`, `test_helper_open_client.py`, and
`test_private_json_open.py` for component and pipe controls. These controls do
not execute installed Lurker. They give no S04 product acceptance credit.
Linux S04 is registered in the development catalog. Require an installed receipt on each host for native acceptance.

Use `observe_helper_source_lease()` when the private request has no CLI loop prompt.
Supply the original caller, image identity, package digest, and optional already-selected root workflow.
Do not supply a loop pathname to that discovery interface.
Admit the installed roles and ancestry before reading the root lease helper's descriptor metadata.
Use `linux_source_loop_candidates()` to require the original live root birth and exact readable source descriptor.
Consider only writable whole-loop block descriptors. Reject path-only descriptors, foreign source inodes, and excessive candidates.
Repeat the original helper birth after descriptor observation.
Descriptor candidates are supporting metadata. Require the complete installed source, backing-loop, and connected-peer proof for one unique match.
An empty or failed discovery is not source absence or native release.

Use `linux_root_observer_witness()` for a frozen root observer's own kernel process handles.
Specify each target's credential role explicitly. Validate its original boot, birth, namespace, and repeated identity.
Read only the observer's own pidfd metadata. Reject foreign targets, terminal handles, nested namespace targets, and repeated identity fields.
The existing login-guardian witness interfaces retain their own admission rules.
The short native control closes its root observer handles after live admission.
Its original login guardian retains separate handles through ordinary release.
Use the persistent open observer and its first-result rules for this noninteractive path.
Require an installed S04 receipt before registering another native OS adapter.

## Installed Linux fixture authority

Use `LinuxStorageFixture` for the case-owned authority channel.
Derive one transaction from the frozen plan digest and case key.
Use protected OS Python and the frozen standard-library program from `administrator_storage_fixture_source()`.
Do not import SDK code as administrator.

Prepare a new source directory and mount leaf below protected, traversable ancestors.
Make both leaves caller-owned 0700. Leave the image absent for the installed product's create command.
Never create encrypted storage or invoke a formatter, mount command, or repair command in this authority.
After product create, bind the private 512 MiB image, both metadata copies, and native source absence.
Require the fixed write, append, and verify observation order. Keep the original encryption and filesystem identities across reopens.
After each product close, verify the original empty leaf, mapper absence, and complete source-reference absence.
Reject an empty foreign bind mount, a replaced directory, and unexpected source entries.
Retire only a verified closed source or an empty prepared fixture. Preserve unbound files and uncertain resources.
Keep protected journals after retirement. Do not repeat preparation or clear uncertainty from a saved-state inspection.
Use `verify-closed` for the final source assertion. Recheck the source, private leaves, and native references at that time.
Do not use a saved claim alone as proof of the current closed source.

Use `cleanup_close()` only after the original admitted open completed.
Recheck package identity. Permit one ordinary credential-free close through the original frontend and paths.
Do not repeat an attempted normal close or race a retained process.
Use `Case.cleanup_private_terminal_operation()` for CLI cleanup and the private JSON cleanup channel for the helper.
Keep the first failed assertion and its original completed prefix. Require independent native release before retirement.

## Installed Linux orchestration

Use `prepare_storage_case_inputs()` before encrypted fixture preparation.
Verify the frozen fixture-lock digest, all four fixed input records, and each available payload.
Reject links, FIFOs, changed files, and additional archive entries through bounded reads.
Keep an unavailable PDF's original pin. Block its dependent case before creating the fixture.
Fail changed bytes at the input assertion. Never replace a pin with observed bytes.
Materialize private named copies on independent inodes for the payload workers.
Refuse an existing or partial materialization. Do not overwrite it on a retry.

`linux_storage_smoke()` connects both installed frontends to the ordered Linux fixture and payload interfaces.
It selects the exact frozen recipe, keeps B05 as its dependency, and checks the installed artifact first.
It records the initial inventory, prepares private leaves, and uses the seven declared product commands.
It checks native source and mount facts before each payload phase.
It imports every action, observes each ordinary close, and rechecks the final source and installed package.
Its finalizer does not extend a failed assertion prefix.
It permits one declared ordinary close after an admitted open. A previous close attempt cannot be replayed.
Retire the source only after native release. Require the initial inventory before declaring cleanup complete.

The six Linux profiles register S03 through `cli-storage` and S04 through `helper-storage`.
Select `--suite storage` for ten cases, including B01–B06, S01, E01, S03, and S04.
The combined `implemented` selection also includes Linux S03 and S04.
Freeze all four storage inputs before SSH. Block S03 and S04 before fixture preparation if an input is unavailable.
Reserve space on the protected fixture filesystem before the product can create its image.
Require the observed `dm_crypt` cohort. Keep the installed package, prompt, and native identity checks active.
Passing component controls mock package, product, and native boundaries. They give no installed-product qualification credit.
Linux S03 and S04 are selectable. Keep the BSD/macOS storage adapters unavailable. Full qualification remains incomplete.

## Original Linux process and peer observations

Record terminal launcher, guardian, and child births in explicit UTC.
Use the same timezone when comparing their original identities.
Use `linux_process_identity()` for the native start tick, parent, group, session, credentials, and namespace identities.
Do not publish the process command name.
Require the same boot and birth for original-process observations.
An unreaped zombie remains present. A timeout or metadata error does not prove absence.

Use `linux_unix_peer()` for one exact connected stream socket.
Request only peer and UID metadata through SOCK_DIAG. Do not dump sockets or read stream bytes.
Match the original kernel cookie when repeating an observation.
These readers do not independently prove a Lurker lease.
Use `linux_lease_source_peer()` to join the original source, writable loop, process births, and control peer.
Use `observe_cli_loop_lease()` for the fixed installed CLI and helper paths and package digests.
Read descriptor metadata through procfs. Do not open or read another process's source descriptor.
Do not publish unrelated descriptor names, process arguments, or file content.

Use the native inspection runner's `on_start` hook to retain the actual original inspection process handle.
The hook receives a separate PID and UTC-birth record after publication.
If birth publication fails, retain that actual handle with an unknown signature. Do not invent a process identity.
Preserve the first publication or hook error. Wait only for the original process or retain it until natural completion.
Do not claim unrelated concurrent processes from the shared retained-process list.

After the first lease proof, keep a kernel pidfd for the original helper.
Use `linux_pidfd_witness()` to bind that descriptor to the same live helper birth.
Require the watcher to be the original CLI guardian. Reject a foreign descriptor or replaced helper.
Repeat the installed lease proof with that witness before sending the credential.
A pidfd terminal event proves termination. It does not provide an exit code or prove that a zombie was reaped.
Use a separate administrator observation to prove original process absence when that assertion is required.
Use `observe_lease_helper_absence()` for the CLI completion check.
Bind the query to the original login guardian and the already-admitted root helper.
This observer reads native metadata only. It does not reap, signal, or detach a resource.
Observe the helper while it holds the lease. Lurker normally releases that helper after mapper open and before filesystem mount.
Prove its original release afterward. Do not require a live helper after a successful mount.

## Controls and remaining integration

Run `test_storage_commands.py`, `test_storage_recipe.py`, and `test_storage_helper_frontend.py` for frozen command and ordering controls.
Run `test_helper_response.py`, `test_private_json.py`, and `test_case_private_json.py` for private transport and case ownership controls.
Run `test_storage_cli_frontend.py`, `test_storage_prompts.py`, and `test_storage_terminal.py` for CLI ordering and private native prompt controls.
Run `test_storage_prompt_authority.py` and `test_linux_loop_identity.py` for proof transport and kernel identity controls.
Run `test_linux_cli_source.py` for backing-image label discovery and ambiguous or foreign lease refusals.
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
Run all 55 payload and namespace actions through separate supervised login-user workers across two normal reopens.
Require source-chain observations before and after each worker. Correlate its original PID and UTC birth with its phase claim.
Keep each action receipt and each native source-chain observation.
Refuse foreign owners, image identities, loop selections, and nonexact mounts through the read-only observer.
Before retirement, prove ordinary unmount, mapper close, original loop release, and absence of source references.
Keep the fixture and lock if any command, identity, or retirement observation remains uncertain.
These encrypted fixtures test the harness and native adapters. They do not invoke Lurker or satisfy B05 admission.

Run `test_linux_luks2_profile.py` and `test_linux_crypt_target.py` for metadata and key-free target refusals.
Run `test_linux_storage_fixture.py` and `test_storage_fixture_case.py` for fixture ownership and case-channel controls.
Run `test_linux_storage_fixture_native.py` on each assigned Linux VM for real directory ownership and conservative retirement.
Run `test_case_storage_cleanup.py` and both frontend controls for single-close cleanup after a payload failure.
Run `test_storage_case_inputs.py` and `test_storage_case_inputs_native.py` for frozen materialization and real pinned bytes.
Run `test_storage_smoke.py` and `test_storage_smoke_cleanup.py` for ordered orchestration and first-failure cleanup controls.
Run `test_linux_unix_peer.py` and `test_linux_process_identity.py` for bounded native metadata decoding.
Run their native counterparts on the six assigned Linux VMs for real socket peers, process sessions, and natural zombie/reap observations.
Run `test_linux_process_fds.py`, `test_linux_lease_identity.py`, and `test_linux_lease_admission.py` for descriptor and installed-process refusals.
Run `test_linux_lease_watch.py` for original process-handle retention and normal termination.
Run `test_linux_lease_native.py` on the six assigned Linux VMs.
Transfer one new sparse source descriptor to a frozen OS-Python helper through SCM_RIGHTS.
Require the real autoclear loop, original source and loop descriptors, bidirectional control peer, executable digest, and pidfd witness.
Refuse changed births, a foreign source, and a non-pidfd descriptor.
Close only the original control channel to request ordinary release. Do not signal the helper.
Verify original helper absence and complete source-reference absence before removing the private source and releasing the lock.
These controls do not execute installed Lurker or prove the installed CLI's complete lifecycle.
Run `test_linux_lease_retirement.py` for fixed-request and unavailable-metadata controls.
Run `test_linux_lease_absence_native.py` on the six assigned Linux VMs.
Keep one root child behind an anonymous pipe until its original birth is recorded.
Close the pipe normally. Let its parent hold the resulting zombie without reaping it.
Require a terminal pidfd and a negative original-absence result at the same time.
Ask only the original parent to reap its child. Then require a positive original-absence result.
Verify both original root processes are absent before declaring the control retired.
Keep the protected intent and completion records. These controls do not execute installed Lurker.
Run `test_linux_process_ancestry.py` and `test_linux_cryptsetup_policy.py` for ancestry and option refusals.
Run `test_linux_cryptsetup_policy_native.py` on the six assigned Linux VMs.
Start the native system cryptsetup tool as the login user against a new sparse source.
Observe its hidden initial passphrase prompt without sending a credential.
Verify the executable, original ancestry, staged identity, and default format options with frozen administrator OS Python.
Refuse a changed crypto birth, foreign source inode, and wrong phase.
Send the terminal's normal EOF character. Require original process completion, unchanged source bytes, and complete source-reference absence.
Remove the source and release the original lock only after those checks.
Withhold native terminal output. Publish only fixed policy fields and ownership observations.
These controls do not format the source, test initialization opens, or execute installed Lurker.
Run `test_linux_process_watch.py` for explicit caller/root process-handle roles.
Run `test_linux_create_retirement.py` and `test_storage_create_authority.py` for fixed retirement and prompt-sequence controls.
Run `test_storage_terminal.py` for actual private PTYs with synthetic installed and native admission boundaries.
Require six policy observations before the three declared create inputs in that control.
An unavailable repeated proof must withhold the credential and preserve the first result.

Run `test_linux_create_phases_native.py` on each assigned Linux VM.
Use a new private 512 MiB file and a passphrase generated only in memory.
Observe the real format and verification prompts. Verify the same original formatter and witnessed caller-owned pidfd before both inputs.
Complete native formatting and independently verify both LUKS2 metadata copies.
Observe the elevated initialization prompt. Verify its root process, original ancestry, witnessed pidfd, and previous formatter absence.
Supply no initializer credential. Send only normal terminal EOF, then prove both original crypto processes are absent.
Require complete source-reference absence before deleting the fixture and releasing its original lock.
Keep all native terminal output withheld. Record completed credential writes and format completion separately.

Save the slave terminal's EOF character before child execution. Do not derive it from a wrapper's later terminal mode.
Wait for stable hidden echo at each private prompt and again before input. A prompt can precede the final echo transition.
Settle terminal changes before ordinary EOF. During final draining, discard late bytes without repeating a prior exposure error.
Keep the first failed or timed-out observation immutable. A fresh control does not replace its receipt.
These controls verify native phase admission and retirement. They do not open the initializer's mapper or run installed Lurker.

Run `test_linux_helper_lease.py` for private-helper role, ancestry, package, peer, and handle refusals.
Its installed executable and native admission boundaries are synthetic.
Run `test_linux_helper_retirement.py` for the fixed two-role retirement request and unavailable-metadata controls.
Run `test_linux_helper_retirement_native.py` on each assigned Linux VM.
Keep the root workflow alive while its original child exits through normal pipe EOF.
Require a terminal child pidfd and a negative absence result while the child remains a zombie.
Let the original parent reap that child. Require child absence while the workflow remains present.
Complete the workflow normally. Then require both original births to be absent.
Keep protected intent and completion records. Verify lock release after original process retirement.
These controls use OS Python. They do not execute installed Lurker or prove a live product source lease.

Run `test_linux_root_lease_native.py` on each assigned Linux VM.
Create one new caller-owned 512 MiB source. Use a distinct root workflow and root lease child.
Transfer the original readable source descriptor through their private root-owned socket.
Require the real writable autoclear loop, source descriptors, bidirectional peer, original ancestry, and two witnessed process handles.
Refuse changed births, a foreign source inode, and a duplicate handle selector.
Close the original control connection normally. Require both original processes and all source references to be absent.
Remove only the owned source and socket after verified release. Keep the protected root completion records.
Run the existing caller-client lease controls separately. Do not widen their caller UID rule.
These controls do not format storage or execute installed Lurker. They do not prove installed helper role admission.
Derive the native control's loop from the root child's descriptors. Reject an explicit loop selector at its observation boundary.
Verify root-observer-owned witnesses for both root actors and the original caller.
Refuse a different target, changed birth, and wrong credential role. Close only those observation handles after the query.
Run `test_linux_helper_source.py` and `test_linux_observer_handles.py` for discovery and self-handle refusal controls.
Run `test_native_probe.py` for original handle delivery, failed publication, immutable errors, and natural completion.
Run `test_storage_prompt_authority.py` to reject ownership of an unrelated concurrent inspector.

Run `test_linux_helper_launch.py` and `test_storage_helper_input.py` for the original installed input recipient and fixed proof schema.
Run `test_private_json_admission.py` for actual private pipes with synthetic installed admission.
Require admission before every request byte. Refusal and an unexpected exception must withhold input through final draining.
Retain a live original inspector and keep its first failed result unchanged after natural completion.
Run the real Linux process-metadata controls only on Linux. Keep synthetic proof checks available on BSD.
These component controls do not qualify an installed helper.

The command constructors, recipes, private channels, both frontends, Linux fixture authority, and mounted worker bridge are implemented.
Linux, FreeBSD and NetBSD CLI and helper orchestrations are selectable in development runs.
Their installed-product receipts establish each native result. Use FREEBSD_STORAGE.md for the GELI/UFS2 source chain.
The independent native Linux encrypted fixture controller is also implemented.
The private-helper create policy, source-lease admission, and root retirement are connected to private JSON.
Require complete installed-product execution on each assigned Linux host.
Complete the other OS source chains and orchestration before selecting their S03 or S04 cases.
Keep the fixed pilot unchanged and the full qualification catalog incomplete until coverage is complete.

Native interface reference: https://btrfs.readthedocs.io/en/latest/btrfs-ioctl.html

LUKS2 metadata reference: https://gitlab.com/cryptsetup/LUKS2-docs/-/blob/main/luks2_doc.tex

Calibration reference: https://man7.org/linux/man-pages/man8/cryptsetup-luksformat.8.html

Device-mapper ABI reference: https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/dm-ioctl.h

Crypt INFO behavior: https://raw.githubusercontent.com/torvalds/linux/master/drivers/md/dm-crypt.c

UNIX socket diagnostic ABI: https://raw.githubusercontent.com/torvalds/linux/master/include/uapi/linux/unix_diag.h

Native process identity: https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html

Native credential identity: https://man7.org/linux/man-pages/man5/proc_pid_status.5.html
