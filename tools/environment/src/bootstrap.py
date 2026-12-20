"""Find Python and Git through a POSIX shell before deploying Python code."""

import json
from pathlib import Path

from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.transport.ssh import RemoteError
from lurker_lab.common.transport import bootstrap_jobs
from . import homebrew_bootstrap, xcode_bootstrap


PREPARE_ROOT = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022
root=$1
login=$(id -un "$SUDO_UID")
owner=${2:-"$login"}
block() { printf '%s\n' "$1" >&2; exit 73; }
[ "$owner" = "$login" ] || block "setup_owner must match SSH login $login"
[ "$root" != / ] && [ "$root" != "$3" ] || block "output_root must be a dedicated directory"

# Resolve parent links once. Create and inspect the workspace from that directory.
parent=${root%/*}
leaf=${root##*/}
mkdir -p "${parent:-/}"
cd -P "${parent:-/}"
physical=$(pwd -P)
[ ! -L "./$leaf" ] || block "linked output_root: $root"
mkdir -p -m 700 "./$leaf"
cd -P "./$leaf"
[ "$(pwd -P)" = "${physical%/}/$leaf" ] || block "unexpected output_root path"
[ ! . -ef "$3" ] || block "output_root must not be the login home"
if [ -z "$(find . -prune -user "$SUDO_UID" -print)" ]; then
    [ -n "$(find . -prune -user 0 -print)" ] || block "refusing to take over $root"
    contents=$(ls -A)
    [ -z "$contents" ] || block "refusing to take over nonempty $root"
fi
chown "$owner" .
chmod 700 .
'''


def prepare_root(transport, identity, root, owner):
    transport.run([identity.sudo, "-n", "/bin/sh", "-c", PREPARE_ROOT, "lurker-setup",
                   str(root), owner, identity.home])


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


INSTALL = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/usr/pkg/bin:/usr/pkg/sbin:/opt/homebrew/bin
export PATH
sudo=$1
manager=$2
shift 2
case "$manager" in
apt)
    "$sudo" -n /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get update
    "$sudo" -n /usr/bin/env DEBIAN_FRONTEND=noninteractive /usr/bin/apt-get install -y --no-remove --no-install-recommends "$@"
    ;;
pacman)
    printf 'LURKER_LAB_PACMAN_BEFORE\n'
    before=$(/usr/bin/pacman -Q)
    printf '%s\n' "$before"
    printf 'LURKER_LAB_PACMAN_END_BEFORE\n'
    printf 'LURKER_LAB_PACMAN_PLAN\n'
    planned=$(/usr/bin/pacman -Sp --needed --noconfirm --print-format '%n %v' "$@")
    printf '%s\n' "$planned"
    if [ -n "$planned" ]; then
        printf '%s\n' "$before" "$planned" | awk 'seen[$1]++ {exit 1}' || {
            echo "Arch bootstrap needs a separate host update" >&2
            exit 69
        }
    fi
    printf 'LURKER_LAB_PACMAN_END_PLAN\n'
    "$sudo" -n /usr/bin/pacman -S --needed --noconfirm "$@"
    printf 'LURKER_LAB_PACMAN_AFTER\n'
    /usr/bin/pacman -Q
    printf 'LURKER_LAB_PACMAN_END_AFTER\n'
    ;;
dnf) "$sudo" -n /usr/bin/dnf install -y "$@";;
zypper) "$sudo" -n /usr/bin/zypper --non-interactive install --no-recommends "$@";;
emerge)
    repository=$("$sudo" -n /usr/bin/portageq get_repo_path / gentoo)
    case "$repository" in
        /*) ;;
        *) printf 'The native Gentoo repository path is unavailable\n' >&2; exit 69;;
    esac
    if [ ! -d "$repository/profiles" ]; then
        "$sudo" -n /usr/bin/emerge-webrsync
    fi
    "$sudo" -n /usr/bin/emerge --noreplace --usepkg --getbinpkg "$@"
    ;;
pkg)
    if [ ! -x /usr/local/sbin/pkg ]; then
        if [ ! -x /usr/sbin/pkg ]; then
            printf 'The native pkg bootstrap utility is unavailable\n' >&2
            exit 69
        fi
        "$sudo" -n /usr/sbin/pkg bootstrap -y
    fi
    "$sudo" -n /usr/local/sbin/pkg install -y "$@"
    ;;
pkgin)
    if [ ! -x /usr/pkg/bin/pkgin ]; then
        release=$(uname -r)
        packages="https://cdn.netbsd.org/pub/pkgsrc/packages/NetBSD/$(uname -m)/${release%%.*}.0/All"
        "$sudo" -n /usr/bin/env PKG_PATH="$packages" /usr/sbin/pkg_add pkgin
    fi
    "$sudo" -n /usr/pkg/bin/pkgin -y update
    "$sudo" -n /usr/pkg/bin/pkgin -y install "$@"
    ;;
pkg_add) "$sudo" -n /usr/sbin/pkg_add "$@";;
brew)
    if [ ! -x /opt/homebrew/bin/brew ]; then
        printf 'Homebrew requires its approved native installation before bootstrap\n' >&2
        exit 69
    fi
    HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 /opt/homebrew/bin/brew install --formula "$@"
    ;;
*) exit 64;;
esac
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


def bootstrap(transport, identity, profile, *, root=None, token=None, journal=None):
    journal = Path(journal) if journal else None
    native_changes = []
    if identity is not None and identity.system == "Darwin":
        native_changes.extend(xcode_bootstrap.prepare(transport, identity, journal.with_name("xcode-bootstrap.json") if journal else None))
        native_changes.extend(homebrew_bootstrap.prepare(
            transport, identity, root=str(Path(root).with_name(Path(root).name + "-homebrew")) if root else None, token=token,
            journal=journal.with_name("homebrew-bootstrap.json") if journal else None))
    record = read_json(journal) if journal and journal.exists() else None
    if record is None:
        before = resolve(transport)
        if before["python"] and before["git"]:
            return before, native_changes
    else:
        before = record["before"]
    if not root or not token or journal is None:
        raise ValueError("missing bootstrap requires a persistent job, lock token, and journal")
    packages = missing_packages(profile, before)
    inputs = {"owner": identity.uid, "machine": identity.machine, "boot": identity.boot,
              "root": str(root), "manager": profile["manager"], "packages": packages}
    if record is not None and record["inputs"] != inputs:
        raise ValueError("bootstrap resume inputs differ from the original operation")
    if record is None:
        record = {"schema": 1, "before": before, "inputs": inputs, "status": "started"}
        atomic_json(journal, record)
    state = bootstrap_jobs.run(transport, root, token, INSTALL,
                               [identity.sudo, profile["manager"], *packages])
    after = resolve(transport)
    if not after["python"] or not after["git"]:
        raise RemoteError("bootstrap completed without a supported Python and Git")
    if profile["manager"] == "pacman":
        from .pacman_cohort import bootstrap_log
        record["cohort"] = bootstrap_log(transport.run(["/bin/cat", str(Path(root) / "worker.log")]).stdout)
    record.update(status="ready", after=after, job=state)
    atomic_json(journal, record)
    return after, native_changes + [{"id": "bootstrap", "before": before, "after": after,
                    "exit": state["exit"], "owner": identity.uid, "job": state,
                    **({"cohort": record["cohort"]} if "cohort" in record else {})}]
