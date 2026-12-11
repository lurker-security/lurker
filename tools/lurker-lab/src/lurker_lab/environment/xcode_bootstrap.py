"""Check native Xcode tools and retain a required console installation step."""

from pathlib import Path
import subprocess

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.ssh import RemoteCommandError, RemoteError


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


def prepare(transport, identity, journal):
    if identity.system != "Darwin" or identity.arch != "arm64":
        raise ValueError("Xcode bootstrap requires the assigned native arm64 Mac")
    before = inspect(transport)
    journal = Path(journal) if journal else None
    saved = read_json(journal) if journal and journal.exists() else None
    owner = {"machine": identity.machine, "boot": identity.boot, "uid": identity.uid}
    if saved is not None and saved["owner"] != owner:
        raise ValueError("Xcode bootstrap identity differs from its original console request")
    if before["ready"] == "yes":
        if saved is None:
            return []
        saved.update(status="ready", after=before)
        atomic_json(journal, saved)
        return [{"id": "bootstrap.xcode", "owner": identity.uid, "before": saved["before"], "after": before}]
    if journal is None:
        raise ValueError("missing Xcode tools require a persistent console-step journal")
    action = ("Complete the Command Line Tools installation at the Mac console. "
              "Then resume this setup operation.") if not before["developer"] else (
                  "Complete the selected Xcode installation and its displayed license or component requests at the Mac console. "
                  "Verify /usr/bin/xcrun --sdk macosx --show-sdk-path. Then resume this setup operation.")
    if saved is None:
        saved = {"schema": 1, "owner": owner, "before": before, "status": "console-required", "action": action,
                 "command": ["/usr/bin/xcode-select", "--install"] if not before["developer"] else None}
        # Persist the request before invoking a command that can open a console dialog.
        atomic_json(journal, saved)
        if saved["command"]:
            result = transport.run(saved["command"], check=False)
            saved["request"] = {"exit": result.returncode,
                                "diagnostic": (result.stdout + result.stderr).decode(errors="replace")[-4000:]}
            atomic_json(journal, saved)
    raise RemoteCommandError(saved["action"], 69)
