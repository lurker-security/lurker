# Scripted desktop input

Use this contract with FRONTENDS.md for S06 and S07 on the ten Unix hosts.
Use a separate native input adapter on macOS. Do not use X11 on the shared Mac.
The input command builder does not complete either desktop case.

## Fixed commands

Use `x11_input_command()` from the standalone tool package.
Supply the selected native `xdotool` path and a fresh owned-window observation.
Require the original desktop PID, window ID, visibility, completion flag, width, and height.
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
The existing S05 query logger writes native output to files.
A private-input executor remains required before this builder can carry S06 credentials.
That executor must retain original processes after an unproven deadline and preserve its first result.

## Acceptance boundary

Run `test_x11_input.py` for fixed commands, bounds, and the private stdin rule.
Run `test_x11_input_native.py` on each disposable Unix host for actual event delivery.
The native controls use a private authenticated Xvfb display and an inert control window.
They compare typed bytes in memory and record a Boolean match.
They verify native event flags, pointer coordinates, normal close, and rejection before input.
They do not execute installed Lurker or provide S06 or S07 acceptance credit.

Keep S06 and S07 unregistered until their complete installed cases are implemented.
For S06, verify the actual control states, refreshed volume list, installed helper, mounted bytes, and final release.
For S07, verify the unequal confirmation state, cancellation, absent target, and unchanged native storage inventory.
Use fixed scripts. Do not require OCR, a model service, or an AI agent during execution.

Upstream input implementation:
https://github.com/jordansissel/xdotool/blob/master/cmd_type.c

Native XTEST reference:
https://xorg.freedesktop.org/releases/current/doc/libXtst/xtestlib.html
