"""Observe installed Xcode tools without requesting an installation."""

import subprocess

from lurker_build.common.transport.ssh import RemoteError


PROBE = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH LC_ALL=C
developer=$(/usr/bin/xcode-select -p 2>/dev/null || true)
sdk=
compiler=
ready=no
if [ -n "$developer" ] && [ -d "$developer" ]; then
    sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path 2>/dev/null || true)
    compiler=$(/usr/bin/xcrun --find clang 2>/dev/null || true)
    if [ -d "$sdk" ] && [ -x "$compiler" ] && "$compiler" --version >/dev/null 2>&1; then ready=yes; fi
fi
printf 'developer\t%s\nsdk\t%s\ncompiler\t%s\nready\t%s\n' "$developer" "$sdk" "$compiler" "$ready"
'''


def inspect(transport):
    return parse_probe(transport.shell(PROBE).stdout)


def inspect_local():
    result = subprocess.run(["/bin/sh", "-c", PROBE], capture_output=True, timeout=30, check=True)
    return parse_probe(result.stdout)


def parse_probe(output):
    values = {}
    for line in output.decode().splitlines():
        name, separator, value = line.partition("\t")
        if not separator or name in values or name not in ("developer", "sdk", "compiler", "ready"):
            raise RemoteError("malformed Xcode bootstrap observation")
        values[name] = value
    if set(values) != {"developer", "sdk", "compiler", "ready"} or values["ready"] not in ("yes", "no"):
        raise RemoteError("incomplete Xcode bootstrap observation")
    for name in ("developer", "sdk", "compiler"):
        if values[name] and not values[name].startswith("/"):
            raise RemoteError("Xcode tool path is not absolute")
    return values
