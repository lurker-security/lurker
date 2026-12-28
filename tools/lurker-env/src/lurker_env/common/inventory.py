"""Validate all site data before making a connection to any host."""

import hashlib
import ipaddress
import json
import re
import tomllib
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

PROJECT_ROOT = Path(__file__).resolve().parents[3]
HOST_IDS = (
    "archlinux", "debian", "ubuntu", "fedora", "opensuse", "gentoo",
    "freebsd", "netbsd", "openbsd", "dragonflybsd", "macos",
)
LAYOUT = {
    "source_root": "source", "setup_root": "environment", "build_root": "build",
    "test_root": "test", "package_root": "packages", "cache_root": "cache",
    "work_root": "work", "result_root": "results", "temp_root": "tmp", "fixture_cache": "fixtures",
}
TOOL_NAMES = {
    "git", "python", "uv", "rustup", "cargo", "rustc", "go", "java", "maven", "cmake", "gpg", "openssl",
}
HOST_FIELDS = {"platform", "user", "port", "output_root", "ssh", "build_jobs", "tools", "devices", "test_in_home", "allow_reboot", "allow_hardware_stress_tests",
               "allow_physical_device_tests"}


@dataclass(frozen=True)
class Host:
    id: str
    ssh: str
    roots: dict[str, str]
    tools: dict[str, str]
    build_jobs: int
    devices: tuple[dict, ...]
    allow_reboot: bool = False
    allow_hardware_stress_tests: bool = False
    allow_physical_device_tests: bool = False
    test_in_home: bool = False
    platform: str = ""
    user: str = ""
    port: int | None = None

    @property
    def profile_id(self):
        return self.platform or self.id

    def native(self):
        """Native workers and the shared machine lock use the platform identity."""
        return replace(self, id=self.profile_id)

    def resolved_roots(self, home: str) -> dict[str, str]:
        resolved = {
            name: home + value[1:] if value.startswith("~/") else value
            for name, value in self.roots.items()
        }
        validate_roots(resolved, self.id)
        return resolved


@dataclass(frozen=True)
class Site:
    path: Path
    hosts: dict[str, Host]
    output_root: Path
    fixture_cache: Path
    baseline_snapshot: Path | None
    parallel_hosts: int
    sha256: str
    paths: dict[str, str]
    keep_builds: int = 5
    keep_test_rounds: int = 5
    setup_owner: str = ""
    gnupg_add_recipients: dict | None = None
    setup_openbsd_memory_maps: bool = False

    @property
    def roots(self):
        """Coordinator directories. Only the native workers own checkouts."""
        return {key: self.output_root / name for key, name in self.paths.items() if key != "source_root"}

    def selected(self, host_id: str | list[str] | None = None) -> tuple[Host, ...]:
        names = list(self.hosts) if host_id is None else [host_id] if isinstance(host_id, str) else host_id
        if not names:
            raise ValueError("Select at least one host")
        if len(names) != len(set(names)):
            raise ValueError("Each host may be selected only once")
        for name in names:
            if name not in self.hosts:
                raise ValueError(f"unknown host ID {name}")
        return tuple(self.hosts[name] for name in names)


def ssh_target(raw, host_id):
    """Support aliases, DNS names and literal IPs. Never pass an SSH option as a host."""
    alias = clean_text(raw.get("ssh"), f"hosts.{host_id}.ssh")
    user = raw.get("user", "")
    if "@" in alias:
        if user or alias.startswith("@"):
            raise ValueError(f"invalid login in hosts.{host_id}.ssh")
        user, alias = alias.split("@", 1)
    if not isinstance(user, str) or (user and not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,63}", user)):
        raise ValueError(f"invalid hosts.{host_id}.user")
    if ":" in alias:
        try:
            alias = str(ipaddress.IPv6Address(alias))
        except ValueError as error:
            raise ValueError(f"invalid hosts.{host_id}.ssh") from error
        if "%" in alias:
            raise ValueError(f"invalid hosts.{host_id}.ssh")
    elif not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,252}", alias):
        raise ValueError(f"invalid hosts.{host_id}.ssh")
    port = positive_integer(raw["port"], f"hosts.{host_id}.port", 65535) if "port" in raw else None
    return alias, user, port


def table(value, label):
    if not isinstance(value, dict):
        raise ValueError(f"{label} must be a table")
    return value


def known_fields(value, allowed, label):
    table(value, label)
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"unknown {label} field {sorted(unknown)[0]}")


def positive_integer(value, label, maximum=None):
    if type(value) is not int or value < 1 or (maximum is not None and value > maximum):
        raise ValueError(f"{label} must be a positive integer" + (f" <= {maximum}" if maximum else ""))
    return value


def clean_text(value, label):
    if not isinstance(value, str) or not value or any(ord(char) < 32 for char in value):
        raise ValueError(f"{label} must be nonempty text without control characters")
    return value


def recipient_rule(value):
    label = "gnupg.add_recipients"
    if (table(value, label).keys() != {"case", "variant", "exclude", "reason"}
            or value["case"] != "A02" or value["variant"] != "gnupg-add"):
        raise ValueError(f"{label} applies only to A02 gnupg-add")
    hosts = value["exclude"]
    if (not isinstance(hosts, list) or any(host not in HOST_IDS for host in hosts)
            or len(set(hosts)) != len(hosts)):
        raise ValueError(f"{label}.exclude must list distinct host IDs")
    if not clean_text(value["reason"], label + ".reason").strip():
        raise ValueError(f"{label} requires a reason")
    return value


def remote_path(value, label, allow_home=True):
    clean_text(value, label)
    absolute = value.startswith("/")
    relative_home = allow_home and value.startswith("~/")
    parts = PurePosixPath(value).parts
    if not (absolute or relative_home) or ".." in parts or value in ("/", "~/"):
        raise ValueError(f"{label} must be an absolute directory or start with ~/ without traversal")
    normalized = str(PurePosixPath(value))
    if "//" in value or value.rstrip("/") != normalized:
        raise ValueError(f"{label} must use a normalized path")
    return normalized


def validate_roots(roots, label):
    paths = [(name, PurePosixPath(remote_path(value, f"{label}.{name}"))) for name, value in roots.items()]
    for index, (name, path) in enumerate(paths):
        for other_name, other in paths[index + 1:]:
            if path == other or path in other.parents or other in path.parents:
                raise ValueError(f"{label}.{name} overlaps {other_name}")


def tools_table(value, label):
    known_fields(value, TOOL_NAMES, label)
    return {name: remote_path(path, f"{label}.{name}", allow_home=False) for name, path in value.items()}


def device_list(value, label):
    if not isinstance(value, list):
        raise ValueError(f"{label} must be an array of tables")
    serials = set()
    devices = []
    for index, device in enumerate(value):
        name = f"{label}[{index}]"
        known_fields(device, {"kind", "serial", "bytes", "transport", "partition_uuid"}, name)
        if device.get("kind") not in ("guest-disk", "physical-sample"):
            raise ValueError(f"invalid {name}.kind")
        for key in ("serial", "transport"):
            clean_text(device.get(key), f"{name}.{key}")
        positive_integer(device.get("bytes"), f"{name}.bytes")
        if device["serial"] in serials:
            raise ValueError(f"duplicate {name}.serial")
        serials.add(device["serial"])
        if device["kind"] == "physical-sample" or "partition_uuid" in device:
            uuid = device.get("partition_uuid", "")
            if not isinstance(uuid, str) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}", uuid):
                raise ValueError(f"invalid {name}.partition_uuid")
        devices.append(dict(device))
    return tuple(devices)


def local_path(value, directory, label):
    clean_text(value, label)
    if value.startswith("~"):
        raise ValueError(f"{label} must be absolute or relative to the site file")
    return (directory / value).resolve()


def shared_layout(config):
    known_fields(config, set(LAYOUT), "paths")
    paths = LAYOUT | config
    seen = set()
    for key, value in paths.items():
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", value):
            raise ValueError(f"paths.{key} must be a directory name directly under output_root")
        if value.casefold() in seen:
            raise ValueError(f"paths.{key} overlaps another directory")
        seen.add(value.casefold())
    return paths


def default_site_path() -> Path:
    return PROJECT_ROOT / "conf/site.toml"


def ansible_root() -> Path:
    return PROJECT_ROOT / "ansible"


def add_site_argument(parser):
    parser.add_argument("--config", type=Path, default=default_site_path(),
                        help="override the private host inventory (default: tools/lurker-env/conf/site.toml)")


def load_site(path: Path, *, package_qa=False) -> Site:
    path = path.resolve()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"invalid site file {path}: {error}") from error
    return parse_site(path, data, package_qa=package_qa)


def parse_site(path, data, *, package_qa=False):
    """Validate an inventory in memory before publishing it or contacting a machine."""
    known_fields(data, {"output_root", "parallel_hosts", "defaults", "hosts", "paths", "baseline_snapshot",
                        "keep_builds", "keep_test_rounds", "setup_owner", "setup_openbsd_memory_maps", "gnupg"}, "site")
    maps = data.get("setup_openbsd_memory_maps", False)
    if not isinstance(maps, bool):
        raise ValueError("setup_openbsd_memory_maps must be a Boolean")
    gnupg = data.get("gnupg", {})
    known_fields(gnupg, {"add_recipients"}, "gnupg")
    rule = recipient_rule(gnupg["add_recipients"]) if "add_recipients" in gnupg else None
    owner = data.get("setup_owner", "")
    if "setup_owner" in data and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", clean_text(owner, "setup_owner")):
        raise ValueError("setup_owner must be a login name")
    paths = shared_layout(data.get("paths", {}))
    parallel = positive_integer(data.get("parallel_hosts", 11), "parallel_hosts", 64)
    output = local_path(data.get("output_root"), path.parent, "output_root")
    defaults = data.get("defaults", {})
    if output == Path("/"):
        raise ValueError("output_root must be a dedicated directory")
    known_fields(defaults, {"output_root", "build_jobs", "tools"}, "defaults")
    default_tools = tools_table(defaults.get("tools", {}), "defaults.tools")
    raw_hosts = table(data.get("hosts"), "hosts")
    hosts = {}
    aliases = set()
    for host_id, raw in raw_hosts.items():
        if (not isinstance(host_id, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,62}", host_id)
                or host_id == "coordinator"):
            raise ValueError("Use a lowercase host ID with letters, digits, hyphens or underscores")
        known_fields(raw, HOST_FIELDS, f"hosts.{host_id}")
        platform = raw.get("platform", host_id)
        if platform not in HOST_IDS:
            raise ValueError(f"unknown platform for {host_id}")
        alias, user, port = ssh_target(raw, host_id)
        target = (alias.casefold(), port or 22)
        if target in aliases:
            raise ValueError(f"duplicate SSH alias {alias}")
        aliases.add(target)
        merged = dict(defaults, **raw)
        base = remote_path(merged.get("output_root"), f"hosts.{host_id}.output_root")
        roots = {key: str(PurePosixPath(base) / name) for key, name in paths.items()
                 if not package_qa or key != "source_root"}
        in_home = raw.get("test_in_home", False)
        if type(in_home) is not bool:
            raise ValueError(f"invalid hosts.{host_id}.test_in_home")
        validate_roots(roots, host_id)
        tools = dict(default_tools, **tools_table(raw.get("tools", {}), f"hosts.{host_id}.tools"))
        jobs = 1 if package_qa else positive_integer(merged.get("build_jobs", 2), f"hosts.{host_id}.build_jobs")
        reboot = raw.get("allow_reboot", False)
        if type(reboot) is not bool or (platform == "macos" and reboot):
            raise ValueError(f"invalid hosts.{host_id}.allow_reboot")
        stress = raw.get("allow_hardware_stress_tests", False)
        if type(stress) is not bool:
            raise ValueError(f"invalid hosts.{host_id}.allow_hardware_stress_tests")
        physical = raw.get("allow_physical_device_tests", False)
        if type(physical) is not bool:
            raise ValueError(f"invalid hosts.{host_id}.allow_physical_device_tests")
        devices = device_list(raw.get("devices", []), f"hosts.{host_id}.devices")
        hosts[host_id] = Host(host_id, alias, roots, tools, jobs, devices, reboot, stress, physical, package_qa and in_home,
                              platform, user, port)
    fixture = output / paths["fixture_cache"]
    baseline = None
    if "baseline_snapshot" in data:
        baseline = local_path(data["baseline_snapshot"], path.parent, "baseline_snapshot")
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return Site(path, hosts, output, fixture, baseline, parallel, digest, paths,
                positive_integer(data.get("keep_builds", 5), "keep_builds"),
                positive_integer(data.get("keep_test_rounds", 5), "keep_test_rounds"), owner, rule, maps)
