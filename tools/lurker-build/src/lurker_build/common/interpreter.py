"""Locate an existing compatible Python without installing or invoking Git."""

from pathlib import PurePosixPath
import shlex

from lurker_build.common.transport.ssh import RemoteError


def search_script(host, script):
    """Find the same private interpreter before and after Env installs tools."""
    roots = getattr(host, "roots", {})
    if "temp_root" not in roots:
        return script
    def quote(path):
        return '"$HOME"/' + shlex.quote(path[2:]) if path.startswith("~/") else shlex.quote(path)

    tools = str(PurePosixPath(roots["temp_root"]).parent / "tools")
    settings = (f'tools={quote(tools)}\n'
                f'export UV_CACHE_DIR={quote(roots["cache_root"])}/uv\n'
                'export UV_PYTHON_INSTALL_DIR="$tools/python"\n'
                'PATH="$tools/bin:$tools/go/bin:$PATH"\n')
    return script.replace("export PATH\n", settings + "export PATH\n", 1)


PROBE = r'''
set -eu
PATH="$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/pkg/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
versioned_pythons() {
    IFS=:
    for dir in $PATH; do
        for file in "$dir"/python3.[1-9][0-9]; do
            if [ -x "$file" ]; then printf '%s\n' "${file##*/}"; fi
        done
    done | LC_ALL=C sort -ru
}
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
for name in python3 $(versioned_pythons); do
    check "$(command -v "$name" || true)"
done
'''


def resolve(transport, *, managed_request=None):
    """An explicit uv request must never fall back to a different interpreter."""
    tools = transport.host.tools
    args = [tools.get("python", ""), tools.get("uv", "")]
    if managed_request:
        args.append(managed_request)
    path = transport.shell(search_script(transport.host, PROBE), args).stdout.decode().rstrip("\n")
    if path and (not path.isprintable() or not PurePosixPath(path).is_absolute()):
        raise RemoteError("unexpected Python interpreter path")
    return {"python": path}
