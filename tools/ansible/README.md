# Development packages

Run from the repository root. Use Ansible with `community.general` on the
coordinator. The full Ansible distribution includes this collection.

```sh
uv tool install ansible --with-executables-from ansible-core
cp -n tools/conf/ansible.cfg.example tools/conf/ansible.cfg
cp -n tools/conf/inventory.example.yml tools/conf/inventory.yml
```

Edit the inventory. Use verified SSH aliases, non-root logins with passwordless
sudo and the target's system Python path. For `lurker-env apply`, keep one
host per platform group, matching the machine and login in [site.toml](../conf/site.toml.example).
Git ignores the private copies and `tools/conf/keys/`.

## Run directly

```sh
export ANSIBLE_CONFIG="$PWD/tools/conf/ansible.cfg"
ansible-playbook tools/ansible/packages.yml --tags list
ansible-playbook tools/ansible/packages.yml --limit debian
ansible-playbook tools/ansible/packages.yml --limit debian -e upgrade=true
```

`--tags list` prints the package lists offline. Omit `--limit` for all hosts.
Use `-e with_optional=true` to install optional ZFS packages.

| Ansible | `lurker-env apply` | Behavior |
| --- | --- | --- |
| Default | Default | Install missing dependencies and upgrade those below their minimums. |
| `-e upgrade=true` | `--upgrade` | Also upgrade all system packages and managed dependencies. |

Both modes stay on the targeted stable OS release. On macOS, package
upgrades cover Homebrew formulae and casks. Arch refreshes its database
only with a full upgrade.

Each [platform file](../conf/group_vars/) groups packages by installer. Ansible
installs both `argo` and `additional` without requiring Argo. It uses the login
account for language tools and Homebrew. Approve [macOS extensions](../../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
at the console.

Set `lurker_output_root` in the inventory to prepare workspace permissions.
On macOS this also locates the DMG libraries under `cache/`. Match the site
paths when using both commands.

## Run through Setup

[`lurker-env apply`](../README.md#1-lurker-env) runs the same playbook with
the selected host and workspace paths, then configures the host and checkout.
Use `--upgrade` to request upgrades. Doctor and Verify only check readiness.
