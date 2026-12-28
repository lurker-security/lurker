# Development packages

Run from the repository root in the [coordinator environment](../../../DIRECTIVES/ENVIRONMENT_SETUP/TOOL.md#prepare-the-coordinator). Use Ansible with `community.general` on the
coordinator. The full Ansible distribution includes this collection.

```sh
uv sync --project tools/lurker-env --locked --extra ansible
. tools/lurker-env/.venv/bin/activate
workspace=/srv/build/lurker/workspace
cd tools/lurker-env/ansible
cp -n ../conf/examples/test-modules.toml ../conf/
cp -n inventory/hosts.example.yml inventory/hosts.yml
```

Create a private `ansible.cfg` in this directory if it is missing.

```ini
[defaults]
inventory = ./inventory/hosts.yml
host_key_checking = True
```

On a macOS coordinator, set the workspace to `/opt/srv/build/lurker/workspace`.
Edit `inventory/hosts.yml`. Use verified SSH aliases, non-root logins with passwordless
sudo and the target's system Python path.
Use one group per platform. The standalone inventory is independent of Env.
Env builds a private, single-target inventory from `../conf/site.toml`
for each job, using the same SSH login, port and alias as the machine check.
The platform profile determines the Python interpreter. The default site uses
this directory’s `ansible.cfg`. External sites need their own
`ansible.cfg` next to the site file. Git ignores `ansible.cfg`, `inventory/hosts.yml` and `keys/`.

When upgrading, move an existing private `../conf/inventory.yml` to
`inventory/hosts.yml` before copying the inventory example.

## Run directly

Run from `tools/lurker-env/ansible/` with the environment above active.

```sh
mkdir -p -m 700 "$workspace/tmp"
export TMPDIR="$workspace/tmp"
export ANSIBLE_LOCAL_TEMP="$TMPDIR/ansible/local"
export ANSIBLE_SSH_CONTROL_PATH_DIR="$TMPDIR/ssh"
export ANSIBLE_HOME="$TMPDIR/ansible"
export ANSIBLE_CONFIG="$PWD/ansible.cfg"
ansible-playbook playbooks/packages.yml --tags list
ansible-playbook playbooks/packages.yml --limit debian
ansible-playbook playbooks/packages.yml --limit debian -e upgrade=true
```

`--tags list` prints the package lists offline. Omit `--limit` for all hosts.
Use `-e with_optional=true` to include optional ZFS packages.
The settings in `conf/test-modules.toml` ([example](../conf/examples/test-modules.toml)) control desktop test
packages, display setup and login checks. Setup keeps the desktop build
dependencies when these tests are disabled. It leaves installed tools in place.

| Ansible | `./tools/lurker-env/lurker_env.py apply` | Behavior |
| --- | --- | --- |
| Default | Default | Install missing dependencies and upgrade those below their minimums. |
| `-e upgrade=true` | `--upgrade` | Upgrade all native repository packages, then run the default installation. |

Use the target release's stable repositories. The upgrade covers Homebrew
formulae on macOS. Casks, direct downloads and language tools installed
outside the native package manager follow the default installation in both modes.

Each [platform file](playbooks/group_vars/) groups packages by installer.
Ansible loads these files beside `packages.yml` even with a separate inventory.
Env sites can supply replacement lists in `group_vars/` beside `site.toml`.
Ansible installs both `argo` and `additional` without requiring Argo. It uses the login
account for language tools and Homebrew. Approve [macOS extensions](../../../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
at the console.

The first raw SSH tasks check the lock and prepare the login workspace
before any module transfer. Use `/srv/build/lurker/workspace/` on Linux
and BSD and `/opt/srv/build/lurker/workspace/` on macOS. If the site uses
custom paths, match the inventory and the local Ansible configuration.
Ansible uses `tmp/` for transfers and `tools/` for private commands.
It leaves native packages and the shared Rust toolchain in place.

## Run through Lurker Env

Run these commands from the repository root. The playbook reads shared
profiles, dependency versions and the Gentoo helper from
[Env sources](../src/lurker_env/). Keep the Ansible directory in this checkout.
Only managed jobs enable the pause and abort callback.

Use `./tools/lurker-env/lurker_env.py run ansible --host debian` for a managed
package job in the [command center](../README.md). The foreground
`./tools/lurker-env/lurker_env.py ansible --host debian` waits for completion.
Neither requires a standalone inventory. Both accept `--upgrade`.

[`./tools/lurker-env/lurker_env.py apply`](../../README.md#environment-setup) runs the same playbook with
the selected host and workspace paths, then configures the host and checkout.
Doctor and Verify only check readiness.
