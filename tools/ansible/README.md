# Development packages

Each platform has one YAML file in [group_vars](group_vars/). Each list separates
what Argo already provides on that platform (`argo`) from what Lurker adds
(`additional`). Argo doesn't provision macOS.

The playbook installs both groups of `os_packages` on Linux and BSD or
`brew_packages` on macOS. It runs independently of Argo.

The other lists are for reference. Each tool has one source. Direct downloads
go in `upstream_downloads`. On Linux and macOS, uv supplies the build account's
Python. Ansible uses the interpreter configured in the inventory.
The rustup lists specify one stable toolchain with rustc, Cargo, rustfmt and
Clippy. DragonFly and OpenBSD use the system Rust package.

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
