"""Validate all site data before making a connection to any host."""

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import tomllib


HOST_IDS = (
    "archlinux", "debian", "ubuntu", "fedora", "opensuse", "gentoo",
    "freebsd", "netbsd", "openbsd", "dragonflybsd", "macos",
)
ROOT_NAMES = ("source_root", "cache_root", "work_root", "result_root")
# Version 2 uses the same relative directory names on every machine.
LAYOUT = {
    "source_root": "source", "setup_root": "environment", "build_root": "build",
    "test_root": "test", "package_root": "packages", "cache_root": "cache",
    "work_root": "work", "result_root": "results", "temp_root": "tmp", "fixture_cache": "fixtures",
}
TOOL_NAMES = {
    "git", "python", "uv", "rustup", "cargo", "rustc", "go", "java", "maven", "cmake", "gpg", "openssl",
}
HOST_FIELDS = {*ROOT_NAMES, "ssh", "build_jobs", "tools", "devices", "allow_reboot", "allow_hardware_stress_tests",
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

    @property
    def test_devices(self):
        """Only pass explicitly permitted storage to native case adapters."""
        return tuple(device for device in self.devices if device["kind"] == "guest-disk"
                     or (device["kind"] == "physical-sample" and self.allow_physical_device_tests is True))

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
    paths: dict[str, str] = field(default_factory=dict)

    @property
    def roots(self):
        """Coordinator directories. Only the native workers own checkouts."""
        return {key: self.output_root / name for key, name in self.paths.items() if key != "source_root"}

    def selected(self, host_id: str | None = None) -> tuple[Host, ...]:
        if host_id is None:
            return tuple(self.hosts.values())
        if host_id not in self.hosts:
            raise ValueError(f"unknown host ID {host_id}")
        return (self.hosts[host_id],)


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
    """Use the launcher's checkout, or the working directory for installed commands."""
    package = Path(__file__).resolve().parents[1]
    if package.parts[-4:] == ("tools", "common", "src", "lurker_lab"):
        return package.parents[2] / "conf/site.toml"
    return Path("tools/conf/site.toml")


def add_site_argument(parser):
    parser.add_argument("--config", type=Path, default=default_site_path(),
                        help="override the private host inventory (default: tools/conf/site.toml)")


def load_site(path: Path, *, package_qa=False) -> Site:
    path = path.resolve()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise ValueError(f"invalid site file {path}: {error}") from error
    version = data.get("version")
    if type(version) is not int or version not in (1, 2):
        raise ValueError("site.version must be 1 or 2")
    known_fields(data, {
        "version", "output_root", "parallel_hosts", "defaults", "hosts",
        "paths" if version == 2 else "fixture_cache", "baseline_snapshot",
    }, "site")
    paths = shared_layout(data.get("paths", {})) if version == 2 else {}
    parallel = positive_integer(data.get("parallel_hosts"), "parallel_hosts", 11)
    output = local_path(data.get("output_root"), path.parent, "output_root")
    defaults = data.get("defaults", {})
    if paths and output == Path("/"):
        raise ValueError("output_root must be a dedicated directory")
    root_fields = {"output_root"} if paths else set(ROOT_NAMES)
    known_fields(defaults, root_fields | {"build_jobs", "tools"}, "defaults")
    default_tools = tools_table(defaults.get("tools", {}), "defaults.tools")
    raw_hosts = table(data.get("hosts"), "hosts")
    if set(raw_hosts) != set(HOST_IDS):
        raise ValueError(f"hosts must contain exactly {', '.join(HOST_IDS)}")
    hosts = {}
    aliases = set()
    for host_id in HOST_IDS:
        raw = raw_hosts[host_id]
        known_fields(raw, HOST_FIELDS.difference(ROOT_NAMES) | root_fields, f"hosts.{host_id}")
        alias = raw.get("ssh")
        if not isinstance(alias, str) or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.@+-]*", alias):
            raise ValueError(f"invalid hosts.{host_id}.ssh")
        if alias in aliases:
            raise ValueError(f"duplicate SSH alias {alias}")
        aliases.add(alias)
        merged = dict(defaults, **raw)
        if paths:
            base = remote_path(merged.get("output_root"), f"hosts.{host_id}.output_root")
            roots = {key: str(PurePosixPath(base) / name) for key, name in paths.items()
                     if not package_qa or key != "source_root"}
        else:
            roots = {name: remote_path(merged.get(name), f"hosts.{host_id}.{name}") for name in ROOT_NAMES
                     if not package_qa or name != "source_root"}
        validate_roots(roots, host_id)
        tools = dict(default_tools, **tools_table(raw.get("tools", {}), f"hosts.{host_id}.tools"))
        jobs = 1 if package_qa else positive_integer(merged.get("build_jobs"), f"hosts.{host_id}.build_jobs")
        reboot = raw.get("allow_reboot", False)
        if type(reboot) is not bool or (host_id == "macos" and reboot):
            raise ValueError(f"invalid hosts.{host_id}.allow_reboot")
        stress = raw.get("allow_hardware_stress_tests", False)
        if type(stress) is not bool:
            raise ValueError(f"invalid hosts.{host_id}.allow_hardware_stress_tests")
        physical = raw.get("allow_physical_device_tests", False)
        if type(physical) is not bool:
            raise ValueError(f"invalid hosts.{host_id}.allow_physical_device_tests")
        devices = device_list(raw.get("devices", []), f"hosts.{host_id}.devices")
        hosts[host_id] = Host(host_id, alias, roots, tools, jobs, devices, reboot, stress, physical)
    fixture = (output / paths["fixture_cache"] if paths else
               local_path(data.get("fixture_cache", str(output / "fixtures")), path.parent, "fixture_cache"))
    baseline = None
    if "baseline_snapshot" in data:
        baseline = local_path(data["baseline_snapshot"], path.parent, "baseline_snapshot")
    digest = hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return Site(path, hosts, output, fixture, baseline, parallel, digest, paths)
