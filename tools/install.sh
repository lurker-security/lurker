#!/bin/sh
# Install the lab commands and Ansible for this login. Run from the checkout.
set -eu
umask 077
case "$(uname -s)" in
    Darwin) workspace=/opt/srv/build/lurker/workspace ;;
    *) workspace=/srv/build/lurker/workspace ;;
esac
test "$(id -u)" != 0 || { echo 'Run the installer as the coordinator login.' >&2; exit 1; }
if [ ! -d "$workspace" ]; then
    sudo /bin/sh -s -- "$workspace" "$(id -un)" "$HOME" < tools/ansible/files/workspace.sh
fi
private() {
    test ! -L "$1" && test "$(find "$1" -prune -type d -user "$(id -u)" -perm 0700 -print)" = "$1" ||
        { echo "Expected a private directory at $1" >&2; exit 1; }
}
private "$workspace"
test "$(cd -P "$workspace" && pwd -P)" = "$workspace"
for path in tools tools/bin cache tmp; do
    test -d "$workspace/$path" || mkdir -m 700 "$workspace/$path"
    private "$workspace/$path"
done
export UV_TOOL_DIR="$workspace/tools"
export UV_TOOL_BIN_DIR="$UV_TOOL_DIR/bin"
export UV_PYTHON_INSTALL_DIR="$UV_TOOL_DIR/python"
export UV_CACHE_DIR="$workspace/cache/uv"
export XDG_CACHE_HOME="$workspace/cache/xdg"
export TMPDIR="$workspace/tmp"
export PATH="$UV_TOOL_BIN_DIR:$PATH"
uv tool install "${1:-./tools}"
uv tool install ansible --with-executables-from ansible-core
printf 'Add %s to the lab command search path.\n' "$UV_TOOL_BIN_DIR"
