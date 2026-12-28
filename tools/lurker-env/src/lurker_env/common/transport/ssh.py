"""Use verified OpenSSH connections and a base-system identity probe."""

from dataclasses import asdict, dataclass
import hashlib
import os
from pathlib import Path
import shlex
import subprocess
import time

from lurker_env.common.inventory import Host


class RemoteError(RuntimeError):
    """The host could not complete a transport operation."""


class RemoteTimeout(RemoteError):
    """OpenSSH did not finish a request within its time limit."""


class RemoteCommandError(RemoteError):
    """A reachable host rejected or failed the requested operation."""

    def __init__(self, message, returncode):
        super().__init__(message)
        self.returncode = returncode


def ssh_options():
    options = ["ssh", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=10",
               "-oServerAliveInterval=15", "-oServerAliveCountMax=3"]
    configured = os.environ.get("LURKER_LAB_SSH_CONFIG")
    if configured:
        path = Path(configured).expanduser().resolve()
        if not path.is_file():
            raise ValueError("LURKER_LAB_SSH_CONFIG must identify an OpenSSH configuration file")
        options += ["-F", str(path)]
    return options


class SSH:
    def __init__(self, host: Host):
        self.host = host
        self.deadline = None

    def run(self, argv, *, data=None, timeout=60, check=True):
        if self.deadline is not None:
            timeout = min(timeout, self.deadline - time.monotonic())
            if timeout <= 0:
                raise RemoteTimeout(f"{self.host.id}: SSH deadline expired")
        command = ssh_options()
        if self.host.user:
            command += ["-l", self.host.user]
        if self.host.port:
            command += ["-p", str(self.host.port)]
        command += [self.host.ssh, shlex.join(list(map(str, argv)))]
        try:
            result = subprocess.run(command, input=data, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise RemoteTimeout(f"{self.host.id}: SSH request timed out") from error
        except OSError as error:
            raise RemoteError(f"{self.host.id}: SSH observation failed: {error}") from error
        if check and result.returncode:
            diagnostic = result.stderr.decode("utf-8", errors="replace")[-4000:]
            message = f"{self.host.id}: remote exit {result.returncode}: {diagnostic}"
            if result.returncode == 255:
                if "timed out" in diagnostic.lower():
                    raise RemoteTimeout(message)
                raise RemoteError(message)
            raise RemoteCommandError(message, result.returncode)
        return result

    def shell(self, script, args=(), **kwargs):
        return self.run(["/bin/sh", "-c", script, "lurker-lab", *args], **kwargs)

    def python(self, interpreter, code, args=(), **kwargs):
        return self.run([interpreter, "-c", code, *args], **kwargs)


IDENTITY_PROBE = r'''
set -eu
PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:/usr/pkg/bin:/usr/pkg/sbin:/opt/homebrew/bin
export PATH LC_ALL=C
system=$(uname -s)
printf 'system\t%s\n' "$system"
printf 'arch\t%s\n' "$(uname -m)"
printf 'release\t%s\n' "$(uname -r)"
printf 'uid\t%s\n' "$(id -u)"
printf 'home\t%s\n' "$HOME"
if [ -r /etc/os-release ]; then
    awk -F= '$1 == "ID" || $1 == "VERSION_ID" {
        key=$1; value=substr($0,index($0,"=")+1); gsub(/[\047\042]/,"",value);
        printf "%s\t%s\n",key,value
    }' /etc/os-release
fi
if [ -r /etc/machine-id ]; then
    printf 'machine\tmachine-id:%s\n' "$(cat /etc/machine-id)"
elif [ -r /etc/ssh/ssh_host_ed25519_key.pub ]; then
    printf 'machine\tssh-key:%s\n' "$(awk '{ print $1 " " $2 }' /etc/ssh/ssh_host_ed25519_key.pub)"
else
    printf 'machine\tnative:%s\n' "$(sysctl -n kern.hostuuid 2>/dev/null || true)"
fi
if [ "$system" = Darwin ]; then
    boot=$(/usr/sbin/sysctl -n kern.bootsessionuuid)
elif [ -r /proc/sys/kernel/random/boot_id ]; then
    boot=$(cat /proc/sys/kernel/random/boot_id)
else
    boot=$(sysctl -n kern.boottime)
fi
printf 'boot\t%s\n' "$boot"
for sudo_path in /usr/bin/sudo /usr/local/bin/sudo /usr/pkg/bin/sudo; do
    if [ -x "$sudo_path" ]; then
        printf 'sudo\t%s\n' "$sudo_path"
        printf 'sudo_uid\t%s\n' "$("$sudo_path" -n /usr/bin/id -u)"
        exit 0
    fi
done
exit 1
'''


NATIVE_IDENTITIES = {
    "archlinux": ("Linux", "x86_64", "arch"),
    "debian": ("Linux", "x86_64", "debian"),
    "ubuntu": ("Linux", "x86_64", "ubuntu"),
    "fedora": ("Linux", "x86_64", "fedora"),
    "opensuse": ("Linux", "x86_64", "opensuse-leap"),
    "gentoo": ("Linux", "x86_64", "gentoo"),
    "freebsd": ("FreeBSD", "amd64", None),
    "netbsd": ("NetBSD", "amd64", None),
    "openbsd": ("OpenBSD", "amd64", None),
    "dragonflybsd": ("DragonFly", "x86_64", None),
    "macos": ("Darwin", "arm64", None),
}


@dataclass(frozen=True)
class Identity:
    host_id: str
    system: str
    arch: str
    release: str
    distribution: str
    distribution_release: str
    uid: int
    home: str
    machine: str
    boot: str
    sudo: str

    def record(self):
        return asdict(self)


def probe_fields(host: Host, output: bytes):
    values = {}
    for line in output.decode("utf-8").splitlines():
        key, separator, value = line.partition("\t")
        if not separator or key in values:
            raise ValueError(f"{host.id}: malformed native identity")
        values[key] = value
    return values


def parse_identity(host: Host, output: bytes) -> Identity:
    values = probe_fields(host, output)
    required = {"system", "arch", "release", "uid", "home", "machine", "boot", "sudo", "sudo_uid"}
    if not required <= values.keys() or any(not values[key] for key in required):
        raise ValueError(f"{host.id}: incomplete native identity")
    system, arch, distribution = NATIVE_IDENTITIES[host.profile_id]
    if values["system"] != system or values["arch"] != arch or (distribution and values.get("ID") != distribution):
        raise ValueError(f"{host.id}: unexpected native OS, distribution, or architecture")
    uid = int(values["uid"])
    if uid <= 0 or values["sudo_uid"] != "0":
        raise ValueError(f"{host.id}: require a non-root login with noninteractive sudo")
    if values["machine"] in ("native:", "machine-id:", "ssh-key:"):
        raise ValueError(f"{host.id}: stable native machine identity unavailable")
    host.resolved_roots(values["home"])
    return Identity(
        host.profile_id, system, arch, values["release"], values.get("ID", ""), values.get("VERSION_ID", ""),
        uid, values["home"], hashlib.sha256(values["machine"].encode()).hexdigest(),
        values["boot"], values["sudo"],
    )


def identify(transport: SSH) -> Identity:
    return parse_identity(transport.host, transport.shell(IDENTITY_PROBE).stdout)


def probe_machine(host, transport_factory):
    """Keep the machine digest even if the alias has an invalid platform profile."""
    machine = None
    try:
        raw = transport_factory(host).shell(IDENTITY_PROBE).stdout
        value = probe_fields(host, raw).get("machine")
        if value and value not in ("native:", "machine-id:", "ssh-key:"):
            machine = hashlib.sha256(value.encode()).hexdigest()
        return parse_identity(host, raw), machine, None
    except (RemoteError, ValueError) as error:
        return None, machine, str(error)


def inspect_hosts(hosts, transport_factory=SSH, *, probe=probe_machine):
    """Probe the complete selection before returning any host eligible for changes."""
    identities = {}
    errors = {}
    machines = {}
    from lurker_env.common import console
    output = console.active()
    for host in hosts:
        console.checkpoint()
        if output:
            output.progress(host.id, "Checking SSH, sudo and machine identity", status="CHECKING")
        identity, machine, error = probe(host, transport_factory)
        if machine:
            machines.setdefault(machine, []).append(host.id)
        if error is not None:
            errors[host.id] = error
        else:
            identities[host.id] = identity
        if output:
            output.checked(host.id, "SSH check failed" if host.id in errors else "SSH and sudo ready")
    for aliases in machines.values():
        if len(aliases) > 1:
            for host_id in aliases:
                duplicate = "duplicate native machine identity: " + ", ".join(aliases)
                errors[host_id] = errors[host_id] + "; " + duplicate if host_id in errors else duplicate
    return identities, errors
