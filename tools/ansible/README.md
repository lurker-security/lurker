# Development packages

Each platform has one YAML file in [group_vars](group_vars/). The playbook installs
`os_packages` on Linux and BSD and `brew_packages` on macOS.

The other lists are for reference. `optional_packages` contains optional repository
packages. Each additional package manager has its own list, such as `pip_packages`
or `rustup_packages`. Direct downloads go in `upstream_downloads`. Comments explain
when a fallback is needed.

Run from this directory with Ansible and `community.general`. List packages offline with

```sh
ansible-playbook -i inventory.example.yml packages.yml --tags list
```

Copy [inventory.example.yml](inventory.example.yml) to `inventory.yml` and set the
SSH hosts, users and Python paths. Keep each host in its platform group.
Linux and BSD use sudo. Gentoo creates the desktop USE file if absent.
Homebrew runs as the macOS login user.

```sh
ansible-playbook -i inventory.yml packages.yml --limit archlinux --check
ansible-playbook -i inventory.yml packages.yml --limit archlinux
```

Omit `--limit archlinux` to target the whole inventory.
