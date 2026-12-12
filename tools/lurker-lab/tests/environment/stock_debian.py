"""Create and observe a disposable Linux or FreeBSD cloud-image guest."""

import argparse
from datetime import datetime, timezone
import grp
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import uuid
import xml.etree.ElementTree as ET

from lurker_lab.common.records import atomic_json, sha256_file


LINUX_PROFILES = {"archlinux": "arch", "debian": "debian", "ubuntu": "ubuntu", "fedora": "fedora",
                  "opensuse": "opensuse-leap", "gentoo": "gentoo"}


def command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f"fixture command failed: {argv!r}\n{(result.stderr or result.stdout)[-4000:]}")
    return result.stdout.strip()


def virsh(uri, *args):
    return command(["virsh", "--connect", uri, *args])


def cloud_transport(profile, mac, seed_input, dns=()):
    """Give Gentoo cloud images a DHCP configuration matched to their MAC."""
    servers = [str(ipaddress.ip_address(value)) for value in dns]
    if profile != 'gentoo':
        if servers:
            raise ValueError('explicit fixture DNS requires the Gentoo networkd profile')
        return []
    if not isinstance(mac, str) or re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}', mac) is None:
        raise ValueError('Gentoo cloud transport requires a canonical MAC address')
    path = Path(seed_input)/'network-config'
    # The Gentoo networkd renderer finds DHCP overrides by the resolved link
    # name. This fixture's fixed VirtIO PCI slot supplies ens3. A different
    # configuration ID loses those overrides in cloud-init 25.1.
    network = {'version': 2, 'ethernets': {'ens3': {'match': {'macaddress': mac}, 'dhcp4': True}}}
    if servers:
        primary = network['ethernets']['ens3']
        primary['nameservers'] = {'addresses': servers}
        primary['dhcp4-overrides'] = {'use-dns': False}
    with path.open('x') as stream:
        stream.write(json.dumps(network, sort_keys=True)+'\n')
    return [path]


def seed_disk(profile, seed):
    value = str(seed)
    if any(character in value for character in ',\r\n'):
        raise ValueError('cloud seed path cannot contain a libvirt argument separator')
    # An empty ds=nocloud SMBIOS hint takes precedence over labeled media and
    # supplies an empty configuration. Use the documented local disk route.
    options = ',format=raw,bus=virtio,readonly=on' if profile == 'gentoo' else ',device=cdrom'
    return 'path='+value+options


def create(args):
    for executable in ("virsh", "virt-install", "qemu-img", "xorriso", "ssh-keygen", "cp"):
        if not shutil.which(executable):
            raise ValueError(f"native fixture tool is missing: {executable}")
    root = args.root.resolve()
    image = args.image.resolve(strict=True)
    if any(character in str(root) + str(image) for character in ",\n\r"):
        raise ValueError("fixture paths cannot contain commas or line breaks")
    address = str(ipaddress.IPv4Address(args.address))
    mac = args.mac.lower()
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", mac):
        raise ValueError("invalid fixture MAC")
    if args.dns and args.profile != 'gentoo':
        raise ValueError('explicit fixture DNS requires the Gentoo networkd profile')
    network = ET.fromstring(virsh(args.uri, "net-dumpxml", args.network))
    reservations = {entry.get("mac", "").lower(): entry.get("ip") for entry in network.findall("./ip/dhcp/host")}
    if reservations.get(mac) != address:
        raise ValueError("fixture MAC and address require an existing DHCP reservation")
    for domain in virsh(args.uri, "list", "--all", "--uuid").split():
        existing = ET.fromstring(virsh(args.uri, "dumpxml", domain))
        if any(entry.get("address", "").lower() == mac for entry in existing.findall("./devices/interface/mac")):
            raise ValueError("fixture MAC already belongs to a domain")
    identifier = uuid.uuid4()
    name = "lurker-lab-stock-" + args.profile + "-" + identifier.hex[:8]
    firmware = args.boot_firmware or ("uefi" if args.profile == "gentoo" else "bios")
    root.mkdir(parents=True, mode=0o711, exist_ok=False)
    # The hypervisor needs to traverse this directory even with a private umask.
    root.chmod(0o711)
    group = grp.getgrnam(args.group).gr_gid
    keys = root / "keys"
    keys.mkdir(mode=0o700)
    seed_input = root / "seed-input"
    seed_input.mkdir(mode=0o700)
    record = {
        "schema": 1, "kind": args.profile + "-cloud-stock", "profile": args.profile, "uri": args.uri, "uuid": str(identifier),
        "name": name, "mac": mac, "address": address, "network": args.network,
        "dns": list(map(str, args.dns)), "phase": "preparing",
        "login_uid": 1001 if args.profile == "freebsd" else 1401,
        "firmware": firmware,
        "created": datetime.now(timezone.utc).isoformat(), "fixture_script_sha256": sha256_file(__file__),
        "image": {"path": str(image), "sha256": sha256_file(image), "bytes": image.stat().st_size},
    }
    atomic_json(root / "fixture.json", record)
    for key in ("client", "host"):
        command(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", name, "-f", str(keys / key)])
    user_data = {
        "hostname": name, "disable_root": True, "ssh_deletekeys": True, "ssh_genkeytypes": [],
        "users": [{"name": "labqa", "uid": 1401, "groups": ["sudo" if args.profile in ("debian", "ubuntu") else "wheel"], "sudo": "ALL=(ALL) NOPASSWD:ALL",
                   "shell": "/bin/sh", "lock_passwd": True,
                   "ssh_authorized_keys": [(keys / "client.pub").read_text().strip()]}],
        "ssh_keys": {"ed25519_private": (keys / "host").read_text(),
                     "ed25519_public": (keys / "host.pub").read_text().strip()},
    }
    if args.profile == "freebsd":
        # RELEASE nuageinit allocates the UID and needs an explicit sudo package.
        user_data["users"][0].pop("uid")
        user_data["packages"] = ["sudo"]
    (seed_input / "user-data").write_text("#cloud-config\n" + json.dumps(user_data, indent=2) + "\n")
    (seed_input / "meta-data").write_text(json.dumps({"instance-id": str(identifier), "local-hostname": name}) + "\n")
    network_files = cloud_transport(args.profile, mac, seed_input, args.dns)
    seed = root / "seed.iso"
    command(["xorriso", "-as", "mkisofs", "-quiet", "-volid", "cidata", "-joliet", "-rock",
             "-o", str(seed), str(seed_input / "user-data"), str(seed_input / "meta-data"), *map(str, network_files)])
    base = root / "base.qcow2"
    command(["cp", "--reflink=auto", "--sparse=always", "--", str(image), str(base)])
    if sha256_file(base) != record["image"]["sha256"]:
        raise ValueError("stock image copy digest differs")
    disk = root / "disk.qcow2"
    command(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(disk), "80G"])
    for path in (base, disk, seed):
        os.chown(path, -1, group)
        path.chmod(0o640)
    (root / "known_hosts").write_text(name + " " + (keys / "host.pub").read_text())
    config = root / "ssh_config"
    config.write_text(
        f"Host {name}\n  HostName {address}\n  User labqa\n  HostKeyAlias {name}\n"
        f"  IdentityFile {json.dumps(str(keys / 'client'))}\n  IdentitiesOnly yes\n"
        f"  UserKnownHostsFile {json.dumps(str(root / 'known_hosts'))}\n"
        f"Include {json.dumps(str(args.ssh_include.expanduser().resolve()))}\n"
    )
    record.update(ssh=name, ssh_config=str(config), disks=[str(disk), str(seed)], phase="launching")
    atomic_json(root / "fixture.json", record)
    boot = ["--boot", "uefi,firmware.feature0.name=secure-boot,firmware.feature0.enabled=no,"
            "firmware.feature1.name=enrolled-keys,firmware.feature1.enabled=no"] if firmware == "uefi" else []
    command([
        "virt-install", "--connect", args.uri, "--name", name, "--uuid", str(identifier),
        "--memory", "4096", "--vcpus", "2", "--cpu", "host-passthrough", "--osinfo", "generic",
        "--import", "--disk", f"path={disk},format=qcow2,bus=virtio", "--disk", seed_disk(args.profile, seed),
        "--network", f"network={args.network},model=virtio,mac={mac}",
        "--graphics", "vnc,listen=127.0.0.1", "--video", "vga",
        *boot,
        "--console", "pty,target.type=serial", "--noautoconsole",
        "--metadata", "description=Lurker lab stock fixture " + str(identifier),
    ])
    record["phase"] = "booting"
    atomic_json(root / "fixture.json", record)
    return record


BASELINE = r'''
set -eu
PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
printf 'system\t%s\n' "$(uname -s)"
printf 'uid\t%s\n' "$(id -u)"
printf 'sudo_uid\t%s\n' "$(sudo -n id -u)"
if [ -r /etc/os-release ]; then
    . /etc/os-release
    printf 'distribution\t%s\n' "$ID"
fi
for name in git python3 uv rustup cargo go java; do
    printf '%s\t%s\n' "$name" "$(command -v "$name" || true)"
done
'''


def status(args):
    import shlex
    root = args.root.resolve()
    record = json.loads((root / "fixture.json").read_text())
    definition = ET.fromstring(virsh(record["uri"], "dumpxml", record["uuid"]))
    if definition.findtext("name") != record["name"]:
        raise ValueError("fixture domain identity changed")
    record["domain_state"] = virsh(record["uri"], "domstate", record["uuid"])
    result = subprocess.run([
        "ssh", "-F", record["ssh_config"], "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
        "-oConnectTimeout=5", record["ssh"], shlex.join(["/bin/sh", "-c", BASELINE]),
    ], capture_output=True, text=True, timeout=30)
    if result.returncode == 0:
        values = dict(line.split("\t", 1) for line in result.stdout.splitlines())
        expected_system = "FreeBSD" if record.get("profile") == "freebsd" else "Linux"
        if values["system"] != expected_system:
            raise ValueError("stock guest OS differs from its assigned image profile")
        profile = record.get("profile", "debian")
        if profile in LINUX_PROFILES and values.get("distribution") != LINUX_PROFILES[profile]:
            raise ValueError("stock guest distribution differs from its assigned image profile")
        if values["uid"] != str(record.get("login_uid", 1401)) or values["sudo_uid"] != "0":
            raise ValueError("stock guest login preconditions differ")
        if "baseline" not in record:
            record["baseline"] = values
        record.update(phase="ready", current=values)
        record.pop("last_observation", None)
    else:
        record["last_observation"] = {"exit": result.returncode, "diagnostic": result.stderr[-1000:]}
    atomic_json(root / "fixture.json", record)
    return record


def main():
    parser = argparse.ArgumentParser()
    actions = parser.add_subparsers(dest="action", required=True)
    provision = actions.add_parser("create")
    provision.add_argument("--root", type=Path, required=True)
    provision.add_argument("--image", type=Path, required=True)
    provision.add_argument("--profile", choices=(*LINUX_PROFILES, "freebsd"), default="debian")
    provision.add_argument("--boot-firmware", choices=("bios", "uefi"))
    provision.add_argument("--uri", default="qemu:///system")
    provision.add_argument("--network", required=True)
    provision.add_argument("--mac", required=True)
    provision.add_argument("--address", required=True)
    provision.add_argument("--dns", type=ipaddress.ip_address, action="append", default=[],
                           help="Gentoo fixture DNS address; repeat for more servers")
    provision.add_argument("--group", default="kvm")
    provision.add_argument("--ssh-include", type=Path, default=Path.home() / ".ssh/config")
    observe = actions.add_parser("status")
    observe.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    record = create(args) if args.action == "create" else status(args)
    print(json.dumps(record, indent=2))
    return 0 if args.action == "create" or record["phase"] == "ready" else 2


if __name__ == "__main__":
    raise SystemExit(main())
