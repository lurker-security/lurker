# Development packages

Each platform has one YAML file in [group_vars](../conf/group_vars/).
`argo` lists packages already provided by Argo and `additional` lists Lurker's additions.
Ansible installs both groups without requiring Argo. Homebrew runs as the macOS login user.

Run from the repository root with Ansible and `community.general`.
Copy the tracked examples once. Git ignores both local files.

```sh
cp -n tools/conf/ansible.cfg.example tools/conf/ansible.cfg
cp -n tools/conf/inventory.example.yml tools/conf/inventory.yml
```

Set SSH aliases, logins and system Python paths. Use the same machines and
login accounts as [site.toml](../conf/site.toml.example). Keep private keys in
`tools/conf/keys/` or use the normal SSH agent.

```sh
export ANSIBLE_CONFIG="$PWD/tools/conf/ansible.cfg"
ansible-playbook tools/ansible/packages.yml --tags list
ansible-playbook tools/ansible/packages.yml --limit archlinux --check
ansible-playbook tools/ansible/packages.yml --limit archlinux
```

Omit `--limit` to select all hosts. Use `-i tools/conf/inventory.example.yml --tags list`
to inspect the example inventory offline.

Add `-e upgrade=true` to update the listed packages. Arch uses the current sync
database and stops on a partial upgrade. Add `-e with_optional=true` to include
the optional ZFS packages where listed.

The playbook installs `os_packages` on Linux and BSD and `brew_packages` on macOS.
The other lists are for reference. The rustup lists specify one stable toolchain
with rustc, Cargo, rustfmt and Clippy. DragonFly and OpenBSD use system Rust.
