# Development packages

Each platform has one YAML file in [group_vars](group_vars/). The playbook installs
`os_packages` from configured repositories, using Homebrew on macOS.
`optional_packages`, `external_packages` and `external_fallbacks` are for reference.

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
