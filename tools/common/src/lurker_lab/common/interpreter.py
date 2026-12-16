"""Locate an existing compatible Python without installing or invoking Git."""

from pathlib import PurePosixPath

from lurker_lab.common.transport.ssh import RemoteError


PROBE = r'''
set -eu
PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/pkg/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
check() {
    if [ -n "$1" ] && [ -x "$1" ] && "$1" -IB -c 'import sys;sys.exit(sys.version_info < (3,11))' 2>/dev/null; then
        printf '%s\n' "$1"
        exit 0
    fi
}
if [ -n "$1" ]; then
    check "$1"
    exit 0
fi
uv=$2
if [ -z "$uv" ]; then uv=$(command -v uv || true); fi
if [ -n "$uv" ] && [ -x "$uv" ]; then
    check "$("$uv" python find --offline --managed-python --no-python-downloads --no-project --no-config "${3:-3}" 2>/dev/null || true)"
fi
if [ -n "${3:-}" ]; then exit 0; fi
for name in python3 python3.15 python3.14 python3.13 python3.12 python3.11; do
    check "$(command -v "$name" || true)"
done
'''


def resolve(transport, *, managed_request=None):
    """An explicit uv request must never fall back to a different interpreter."""
    tools = transport.host.tools
    args = [tools.get("python", ""), tools.get("uv", "")]
    if managed_request:
        args.append(managed_request)
    path = transport.shell(PROBE, args).stdout.decode().rstrip("\n")
    if path and (not path.isprintable() or not PurePosixPath(path).is_absolute()):
        raise RemoteError("unexpected Python interpreter path")
    return {"python": path}
