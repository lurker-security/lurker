# Scripted desktop input

Use this contract with FRONTENDS.md for S06 and S07 on the ten Unix hosts.
Use a separate native input adapter on macOS. Do not use X11 on the shared Mac.
The input command builder does not complete either desktop case.

## Fixed commands

Use `x11_input_command()` from the standalone tool package.
Supply the selected native `xdotool` path and a fresh owned-window observation.
Require the original desktop PID, window ID, visibility, completion flag, width, and height.
Use the native observer's `identity PID` command for a fresh observation after private input.
This command reads window properties. It does not capture pixels or close the window.
The desktop guardian must verify the original application and private display before dispatch.
Verify the selected tool bytes against their recorded digest.

Use only the fixed focus, text, key, click, and scroll actions.
Keep pointer coordinates inside the observed window.
Limit scroll commands to the declared direction and count.
Keep key sequences in the fixed list. Do not accept arbitrary commands or held modifiers.

Focus the original window before each input command.
Use window-relative coordinates for pointer commands.
Keep the window stack empty for key and text commands. This selects native XTEST input.
An explicit keyboard `--window` option selects XSendEvent and does not satisfy this input contract.

## Private text

Use `xdotool type --clearmodifiers --delay 8 --file -` for printable test text.
Send the text through stdin and close the pipe after the complete input.
Do not put text in command arguments, environment variables, temporary files, or public records.
The command object hides stdin from its normal representation. Do not serialize that object into evidence.

Keep native output in memory. Publish fixed completion, process, and input-delivery facts only.
The existing S05 query logger writes native output to files. Do not use it for typed input.
Use `X11InputProcess` from `x11_input_process.py` inside the desktop process owner.
Verify the original application and display before construction. Supply the fresh window identity.
The executor verifies the tool digest before launch and before it releases the execution gate.
It records the original child birth in memory before it sends private input.
The owner must journal that identity before it calls `observe()`.
Hold commands without text behind the same gate. Do not dispatch a key or pointer action before the journal write.
Call `refuse()` if journal admission or repeated ownership checks fail. Do not release that command.

Require a quiet command, exit zero, complete input, and EOF on both output pipes.
Command completion proves input dispatch only. It does not prove a control state or storage result.
Publish the executor's fixed facts. Never publish native output or a digest of private input.

Keep the executor object and its original process handle after a deadline.
Stop unsent input. Do not retry an action that may have reached the application.
Call `pump()` until the original child exits and both output pipes reach EOF.
Do not start another action or close the application or display while this command remains pending.
Keep the first observation unchanged when late output or exit becomes available.

## Owned workflow

Use `X11InputOwner` from `x11_input_owner.py` with `run_desktop(request, workflow=fixed_script)`.
The workflow is an internal script function. Do not load a function from an operator request.
The X11 S05 entry point verifies the startup window and its event loop before any typed input.

The input owner requires the original application and display process handles and birth records.
Before each command, verify those records, the installed application bytes, the observer, the tools, and the authorization file.
Require the same visible window, PID, width, and height from the native identity observer.
Record the gated input child. Repeat the ownership checks before `observe()` releases the command.
Stop further dispatch after a command fails or remains unresolved.

For a scripted input workflow, discard application stdout and stderr from launch.
Use window properties and protocol replies. Do not capture images.
Call `checkpoint()` before scripted coordinates. Require the same 1160 × 820 window to answer a new ping.
On the private S07 display only, copy the selected test field. Compare the UTF-8 selection with private stdin.
Require the original window to have focus. The observer returns only window facts and a completion flag.
Never copy a credential that can open a volume. Do not use a shared clipboard.
Keep typed-command output in private pipes. Publish fixed command facts and terminal facts only.

If input remains pending, write the first `result.json` with the failed observation and retained resources.
Keep the process owner alive. Drain every original input process and its pipes.
After the original input finishes, attempt ordinary application close and display cleanup.
Write the later cleanup facts to `eventual.json`. Do not replace the first result or change its failed verdict.
An installed S06 or S07 case must still verify its complete frontend and storage acceptance conditions.
If the display fails before application launch, retire any prepared or closed fixture and verify the native inventory.
Record a display block only after clean release. Fail an application error or uncertain cleanup.

## Acceptance boundary

Run `test_x11_input.py` for fixed commands, bounds, and the private stdin rule.
Run `test_x11_input_process.py` for private pipes, rejected output, the execution gate, and deadline retention.
Run `test_x11_input_owner_native.py` for original ownership, journal admission, and refusal before input.
Run `test_x11_input_native.py` on each disposable Unix host for actual event delivery.
Run `test_x11_desktop_native.py` for private application output, retained input, immutable failure, and later normal close.
The native controls use a private authenticated Xvfb display and an inert control window.
They compare typed bytes in memory and record a Boolean match.
They verify native event flags, pointer coordinates, normal close, and rejection before input.
They do not execute installed Lurker or provide S06 or S07 acceptance credit.

The frontend and implemented selections register Linux and BSD S06 and S07.
On macOS, use native input for S06 and S07. For S07, verify that the installed desktop rejects unequal passwords without starting the helper for creation.
The Linux and BSD S07 adapters use the fixed mismatch flow and native helper execution observation in DESKTOP_CREATE_MISMATCH.md.
For S06, verify each native transition, volume list, installed helper execution, mounted bytes, and final release.
For S07 on X11, verify unequal field contents before and after the click. On macOS verify delivery and the refusal effects. Check cancellation, target absence and unchanged storage on both.
Use fixed scripts. Do not require OCR, a model service, or an AI agent during execution.

## S09 rendering and controls

Use a fresh private home for each variant. On X11, run the form, appearance
and recipient menu cases separately. Check the active tab, selected action,
heading and expected changes with fixed regions of the software frame.
Check light, dark and system settings and the zoom controls. On a menu
failure, keep the last verified image and the observed exit code.
Do not replace the missing image with an earlier frame.

On macOS, require prior window capture approval for S09. Capture the owned
window only. Block the case if approval is absent. Do not request access
during the run. Use the same fixed checks for the Mac forms, appearance,
options and zoom. Record each completed action in order.

## S10 file operations

Keep the inputs and outputs in a new private directory. On X11, save the
empty form before entering paths or credentials. Never capture a populated
file form or copy private input to the clipboard. On macOS, use the original
window number and process for input. Record delivery counts on failure.
The file cases do not need screen capture on the Mac.

1. Encrypt the sample with age. Check the header, the private output mode
   and the absence of the sample in that output. Decrypt to a new file.
   Compare both source files and the restored bytes.
2. In a separate case, generate a 32-byte key file and an age identity.
   Check the identity format and verify that the first file did not change.
3. On the private X11 display, drop the single designated sample on the
   Shredder. Cancel the first request and compare the original file.
   Confirm Scramble. Verify the changed bytes on the same file. Confirm
   Shred. Verify a second overwrite and a zero link count on the open file.
   Require an empty sample directory. Use no device or operator file.

Close the original window normally and check removal of the private files.

## S06 helper execution observation

Use `DesktopExecClient` for the Linux storage workflow.
It uses the same exact-inode fanotify mark and two control executions as the S07 observer.
Send the allow response for every permission event. Read process and file metadata only.
Do not inspect helper arguments or application input.

Start the observer while the original desktop is alive. Complete the first control before input.
Use these acknowledged phases in this order:

1. `create`.
2. `open-write`.
3. `close-write`.
4. `open-append`.
5. `close-append`.
6. `open-verify`.
7. `close-verify`.

Start each phase before its desktop action. Require at least one helper execution in each phase.
Bind each kernel event to the original desktop's live process ancestry and native namespaces.
Admit only the assigned login UID or root. Retain each original process descriptor until final observation.
Refuse a missing phase, changed order, execution outside that ancestry, overflow, or expired deadline.
Limit each phase to 16 executions and the complete observation to 64 distinct helper processes.

Keep observation active through normal desktop close. Complete the second control after desktop exit.
Require all original helper processes to be absent. Remove the exact mark and read the remaining queue.
Require event and allow counts to equal the seven phase counts plus the two controls.
Close the original observer before package restoration. Preserve the first failure after cleanup.

Run `test_desktop_exec_native.py` on each assigned Linux VM.
Its private OS executable checks a complete sequence, an execution from another parent, and an empty phase.
These controls do not provide S06 product acceptance.
Use [the installed S06 contract](DESKTOP_STORAGE.md) for the complete scripted lifecycle and native acceptance checks.

On BSD, keep a private inherited `ktrace` for the original desktop. Check the installed helper path and its package digest. Add one native marker before each UI action. Match the helper execution and exit to the marked phase. R06 uses the two `open-append` and `close-append` phases. Keep raw trace records private. A complete case requires helper activity in every required phase. If input stops early, a valid trace can still prove that the original desktop and the observed helpers exited.

On OpenBSD, use numeric syscall arguments in `kdump` and request only syscall and pathname records. Join a wrapped pathname only when the trace marks its continuation. On DragonFly BSD, a successful exec can return on thread 1 after a call on another thread of the same process. Keep the pathname observation tied to the original thread.

The stock DragonFly BSD kernel can end tracing when the helper's child executes setuid `sudo`. The native trace then lacks the exec return and later helper records. Before S06 or R06 prepares a vault, read `kern.ktrace_suid`. If the value is `0` or unavailable, record a setup block for the missing exec observation. If the value is `1`, still verify the exact helper execution and exit in every phase. Preserve the kernel tracing settings. S07 uses its independent mismatch trace and does not require this setting.

### macOS input and helper execution

Use the [Mac session check](DESKTOP_WINDOW.md#macos-window-lifecycle) first.
Use the installed desktop and its helper. Verify the package, process and executable.
Require a 1160 by 820 point content area. Allow up to 80 more points for the title bar.
Before each event group, check the console, executable, original unique visible window and Accessibility focus.
Use a passive event tap restricted to that PID. Give each posted event a private random tag.
Require each tag in order. Reject a missing, foreign or repeated event. Never read the event text.
Keep private input and application output out of evidence. For storage cases, do not use the clipboard or capture the screen.

The stock Slint build does not provide an Accessibility tree for the form.
Use [the Vault controls](DESKTOP_MANAGE.md#input-and-synchronization).
Offset content coordinates by the observed title bar height.
For Create, set Destination, Size, New passphrase and Confirm at x=600
with y=297, 355, 412 and 470. Use Command-A before replacing text.
Recheck the mounted identity before each Unmount.
Refuse other encrypted images, active APFS entries and VeraCrypt sessions.

Use the kernel clock and audit tokens to bind each installed helper execution and exit to the original desktop.
Use independent native volume observations before and after each operation.
Compare the native image and volume inventories. Verify payloads across each close and reopen.
Retain uncertain resources. A delivered event alone cannot prove a storage action.
See [the Mac refusal procedure](DESKTOP_CREATE_MISMATCH.md#macos-create-refusal) for S07.

### macOS helper execution control

Run this command from the repository root on the assigned Mac. Activate the development environment first.

```sh
LURKER_LAB_NATIVE_MAC_HELPER=1 PYTHONPATH=tools/common/src \
  python3 -m unittest discover -s tools/qa/tests -p test_macos_helper_observer_native.py
```

The control uses two private test programs. It starts the native `eslogger` process with `sudo -n`. It selects the two executable paths and reads the exec and exit events through a pipe. It uses the same kernel clock for the commands and events. It verifies the original parent process, one helper execution in each phase, both helper exits, and the original parent exit.

Read the executable paths, audit token process IDs and versions, event times, and exit status. Discard the raw events. Publish the phase counts and exit count. Stop if the observer stops early, the record layout changes, or a required event is missing. Use the installed Mac cases for product acceptance.

Upstream input implementation:
https://github.com/jordansissel/xdotool/blob/master/cmd_type.c

Native XTEST reference:
https://xorg.freedesktop.org/releases/current/doc/libXtst/xtestlib.html
