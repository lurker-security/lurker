#!/bin/sh
# Link the coordinator commands to this checkout.
set -eu
umask 077
test "$#" -eq 0 || { echo 'Usage: sh tools/install.sh' >&2; exit 1; }
cd "$(dirname "$0")/.."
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
for path in cache tmp; do
    test -d "$workspace/$path" || mkdir -m 700 "$workspace/$path"
    private "$workspace/$path"
done
export UV_CACHE_DIR="$workspace/cache/uv"
export XDG_CACHE_HOME="$workspace/cache/xdg"
export TMPDIR="$workspace/tmp"
test -x .venv/bin/python || uv venv --python '>=3.11' .venv
uv pip install --python .venv/bin/python -r tools/pyproject.toml ansible

# Remove the two previous installations before linking the commands.
if [ -f "$workspace/tools/lurker-lab/uv-receipt.toml" ]; then
    private "$workspace/tools"
    private "$workspace/tools/bin"
    UV_TOOL_DIR="$workspace/tools" UV_TOOL_BIN_DIR="$workspace/tools/bin" uv tool uninstall lurker-lab
fi
if uv pip show --python .venv/bin/python lurker-lab >/dev/null 2>&1; then
    uv pip uninstall --python .venv/bin/python lurker-lab
fi
ln -sf ../../tools/environment/lurker_env.py .venv/bin/lurker-env
ln -sf ../../tools/build/lurker_build.py .venv/bin/lurker-build
ln -sf ../../tools/qa/lurker_test.py .venv/bin/lurker-test
ln -sf ../../tools/qa/lurker_test_worker.py .venv/bin/lurker-test-worker
printf 'Activate the coordinator tools with . .venv/bin/activate\n'
