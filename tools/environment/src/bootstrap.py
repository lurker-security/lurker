"""Locate the worker interpreter and Git without installing anything."""

import json

from lurker_lab.common.transport.ssh import RemoteError


RESOLVE = r'''
set -eu
PATH="$HOME/.local/bin:$HOME/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/pkg/bin:/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/sbin:/usr/pkg/sbin"
export PATH
versioned_pythons() {
    IFS=:
    for dir in $PATH; do
        for file in "$dir"/python3.[1-9][0-9]; do
            if [ -x "$file" ]; then printf '%s\n' "${file##*/}"; fi
        done
    done | LC_ALL=C sort -ru
}
configured_python=$1
configured_uv=$2
configured_git=$3
if [ -n "$configured_git" ]; then
    git=
    if [ -x "$configured_git" ]; then git=$configured_git; fi
else
    git=$(command -v git || true)
fi
python=
if [ -n "$configured_python" ]; then
    if [ -x "$configured_python" ] && "$configured_python" -c 'import sys; assert sys.version_info >= (3,11)' 2>/dev/null; then
        python=$configured_python
    fi
else
    uv=$configured_uv
    if [ -z "$uv" ]; then uv=$(command -v uv || true); fi
    if [ -n "$uv" ] && [ -x "$uv" ]; then
        python=$("$uv" python find --offline --managed-python --no-python-downloads --no-project --no-config '>=3.11,<4' 2>/dev/null || true)
    fi
    if [ -z "$python" ]; then
        for name in python3 $(versioned_pythons); do
            candidate=$(command -v "$name" || true)
            if [ -n "$candidate" ] && "$candidate" -IB -c 'import sys; sys.exit(sys.version_info < (3,11))' 2>/dev/null; then
                python=$candidate
                break
            fi
        done
    fi
fi
printf 'python\t%s\n' "$python"
printf 'git\t%s\n' "$git"
'''


def resolve(transport):
    tools = transport.host.tools
    result = transport.shell(RESOLVE, [tools.get("python", ""), tools.get("uv", ""), tools.get("git", "")])
    values = {}
    for line in result.stdout.decode().splitlines():
        key, separator, value = line.partition("\t")
        if not separator or key in values or key not in ("python", "git"):
            raise RemoteError("malformed bootstrap tool paths")
        if value and not value.startswith("/"):
            raise RemoteError("bootstrap tool did not resolve to an absolute path")
        values[key] = value
    if set(values) != {"python", "git"}:
        raise RemoteError("incomplete bootstrap tool paths")
    if values["python"]:
        # Resolve and check again through a fresh noninteractive connection.
        code = "import json,sys; assert sys.version_info >= (3,11); print(json.dumps({'python':sys.executable,'version':list(sys.version_info[:3])}))"
        values["interpreter"] = json.loads(transport.python(values["python"], code).stdout)
    return values


def external_paths(host, profile):
    """Only pre-require configured paths that bootstrap cannot supply."""
    names = {"python", "git"}.intersection(host.tools)
    if profile.get("manager") == "brew":
        python = profile["bootstrap"][1].replace("@", "")
        if host.tools.get("python") in ("/opt/homebrew/bin/python3", "/opt/homebrew/bin/" + python):
            names.discard("python")
        if host.tools.get("git") == "/opt/homebrew/bin/git":
            names.discard("git")
    return [name for name in ("python", "git") if name in names]


def invalid_paths(host, tools, profile):
    return [name for name in external_paths(host, profile) if not tools[name]]


def missing_packages(profile, tools):
    """Bootstrap only the tools needed to run the native worker."""
    return [package for tool, package in zip(("git", "python"), profile["bootstrap"]) if not tools[tool]]
