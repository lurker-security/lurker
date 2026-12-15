# Optional KVM lab

Use [stock_debian.py](stock_debian.py) on a libvirt host to prepare a disposable
Linux or FreeBSD guest from a cloud image. Environment Setup, Build and Packaging,
and Test Suites use the running SSH hosts in `site.toml`. They do not call this helper.

## Prepare a guest

Run the following commands from the repository root. The helper uses the
shared Python record utilities in `tools/lurker-lab/src`.

```sh
export PYTHONPATH=tools/lurker-lab/src
python kvm/stock_debian.py create --help
python kvm/stock_debian.py status --help
```

Use `virsh`, `virt-install`, `qemu-img`, `xorriso`, `ssh-keygen`, `ssh` and `cp`.
The defaults are `qemu:///system` and group `kvm`.

1. Select `archlinux`, `debian`, `ubuntu`, `fedora`, `opensuse`, `gentoo` or
   `freebsd`. Supply the matching QCOW2 cloud image.
2. Reserve an unused MAC and IPv4 address in the selected libvirt network.
3. Choose a new directory outside the checkout. The helper copies the image,
   checks its digest and creates an 80 GiB virtual disk. It generates private
   client and server keys for this guest. It leaves existing VMs unchanged.

```sh
python kvm/stock_debian.py create --profile "$profile" --root "$root" \
    --image "$image" --network "$network" --mac "$mac" --address "$address"
python kvm/stock_debian.py status --root "$root"
```

Repeat `status` until the guest is ready. It checks the OS, SSH login and
passwordless sudo. It saves the first baseline in `fixture.json` and updates
the current observations. The generated `ssh_config` contains the guest alias.

## Profile details

- Gentoo uses UEFI by default. Other profiles use BIOS. Select
  `--boot-firmware bios` or `--boot-firmware uefi` if the image requires it.
- Gentoo uses a read-only VirtIO seed disk and DHCP matched to its assigned
  MAC. If DHCP supplies unusable DNS servers, repeat `--dns IP_ADDRESS` for
  each replacement. This Gentoo option keeps DHCP addressing and the OS
  DNSSEC setting. The helper records the selected servers. Keep package
  signature checks enabled. See the cloud-init version 2 network format at
  https://docs.cloud-init.io/en/latest/reference/network-config-format-v2.html
- FreeBSD uses `nuageinit` to allocate the account and installs sudo at first
  boot. Wait for package updates and any restart to finish before setup.
- This helper has no profiles for macOS, NetBSD, OpenBSD or DragonFly BSD.

## Local tests

Run the helper tests without starting a guest or contacting libvirt.

```sh
PYTHONPATH=tools/lurker-lab/src python -m unittest discover -s kvm
```
