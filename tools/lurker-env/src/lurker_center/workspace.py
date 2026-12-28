"""Serialize inventory edits and job admissions for all clients of one site."""

import fcntl
import hashlib
import os
import stat
import tomllib
from contextlib import contextmanager
from pathlib import Path

import tomlkit

from lurker_env.common.inventory import parse_site
from lurker_env.common.records import atomic_bytes, read_json
from lurker_env.common.source import private_directory

EDITABLE = {"platform", "ssh", "user", "port", "output_root", "build_jobs"}
TERMINAL = {"succeeded", "failed", "blocked", "aborted", "interrupted"}


def host_record(host):
    """Expose only connection and setup settings needed by the editors."""
    return {
        "id": host.id,
        "platform": host.profile_id,
        "ssh": host.ssh,
        "user": host.user,
        "port": host.port,
        "output_root": str(Path(host.roots["work_root"]).parent),
        "build_jobs": host.build_jobs,
    }


class Workspace:
    def __init__(self, config):
        path = Path(config).expanduser().absolute()
        self.path = path.parent.resolve() / path.name
        self.key = hashlib.sha256(os.fsencode(self.path)).hexdigest()[:16]

    @contextmanager
    def transaction(self):
        # Lock the directory. Replacing the TOML file must not replace the lock.
        descriptor = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield self.site()
        finally:
            os.close(descriptor)

    def _read(self):
        if self.path.is_symlink():
            raise ValueError("Select the real site file instead of a symbolic link")
        if self.path.exists():
            if not stat.S_ISREG(self.path.stat().st_mode):
                raise ValueError("The site path must be a regular file")
            return self.path.read_text(encoding="utf-8")
        # Visiting an empty command center never writes a sample inventory or starts SSH.
        home = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state")
        return tomlkit.dumps(
            {
                "output_root": str(home.absolute() / "lurker-env" / self.key),
                "parallel_hosts": 11,
                "defaults": {"build_jobs": 2},
                "hosts": {},
            }
        )

    def site(self):
        return parse_site(self.path, tomllib.loads(self._read()))

    def state(self, site):
        return site.roots["setup_root"] / "center" / self.key

    def jobs(self, site):
        path = self.state(site) / "jobs.json"
        if not path.exists():
            return {}
        private_directory(path.parent)
        return read_json(path)

    def hosts(self):
        return [host_record(host) for host in self.site().hosts.values()]

    def update_host(self, action, name, fields=None, *, expected=None):
        fields = dict(fields or {})
        if action not in {"add", "edit", "remove"} or not isinstance(name, str):
            raise ValueError("Invalid host action or name")
        if set(fields) - EDITABLE or (action == "remove" and fields):
            raise ValueError("Unexpected host settings")
        with self.transaction() as site:
            if expected is not None and expected != site.sha256:
                raise ValueError("Inventory changed. Reopen the host editor and check the current settings.")
            exists = name in site.hosts
            if action == "add" and exists:
                raise ValueError(f"Host {name} already exists")
            if action != "add" and not exists:
                raise ValueError(f"Unknown host {name}")
            if any(job["host"] == name and job["status"] not in TERMINAL for job in self.jobs(site).values()):
                raise ValueError(f"Finish or abort the active job on {name} before changing it")

            text = self._read()
            document = tomlkit.parse(text)
            hosts = document["hosts"]
            if action == "remove":
                del hosts[name]
            else:
                if not exists:
                    hosts[name] = tomlkit.table()
                entry = hosts[name]
                if "ssh" in fields and "user" not in fields:
                    if "@" in str(fields["ssh"]):
                        entry.pop("user", None)
                    elif "@" in entry.get("ssh", ""):
                        fields["user"] = site.hosts[name].user
                elif "user" in fields and "ssh" not in fields and "@" in entry.get("ssh", ""):
                    fields["ssh"] = site.hosts[name].ssh
                for key, value in fields.items():
                    if key in ("user", "port") and value in ("", None):
                        entry.pop(key, None)
                    elif type(value) not in (str, int):
                        raise ValueError(f"Invalid value for {key}")
                    else:
                        entry[key] = value
                if not entry.get("output_root") and "output_root" not in document.get("defaults", {}):
                    prefix = "/opt" if entry.get("platform", name) == "macos" else ""
                    entry["output_root"] = prefix + "/srv/build/lurker/workspace"
            if not hosts:
                document["hosts"] = tomlkit.table()
            proposed = tomlkit.dumps(document)
            result = parse_site(self.path, tomllib.loads(proposed))
            if self._read() != text:
                raise ValueError("Site file changed during edit. Reload the inventory.")
            atomic_bytes(self.path, proposed.encode("utf-8"))
            return [host_record(host) for host in result.hosts.values()]
