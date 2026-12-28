"""A durable per-site queue shared by CLI, terminal and web clients."""

import fcntl
import hashlib
import os
import stat
import subprocess
import sys
import threading
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from lurker_env.common.console import clean
from lurker_env.common.control import Gate, owns_lease
from lurker_env.common.inventory import HOST_IDS
from lurker_env.common.layout import setup_base
from lurker_env.common.records import atomic_json, json_bytes, read_json
from lurker_env.common.source import git, private_directory
from lurker_env.environment.cli import operation_id

from .checks import unmet_checks
from .workspace import TERMINAL, Workspace, host_record

KINDS = {"doctor": "Doctor", "ansible": "Ansible", "setup": "Environment setup"}
RETRYABLE = {"failed", "blocked", "interrupted"}
CHUNK = 64 * 1024
SOURCE = Path(__file__).resolve().parents[1]
PROJECT = SOURCE.parent
DEFAULT_REPO = PROJECT.parent.parent if PROJECT.parent.name == "tools" else None


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def fingerprint(host):
    return hashlib.sha256(json_bytes(asdict(host))).hexdigest()


def operation_root(site, job):
    base = setup_base(site)
    if job["kind"] == "doctor":
        base = base / "doctor"
    return base / job["id"]


def worker_request_exists(site, job):
    path = operation_root(site, job) / "hosts" / job["host"] / "request.json"
    return job["kind"] == "setup" and not path.is_symlink() and path.is_file()


def active(job):
    return job["started_at"] is not None and job["status"] not in TERMINAL


def finish(job, status, detail, **result):
    job.update(status=status, finished_at=now(), detail=clean(detail)[:2000], **result)


def visible(job, directory):
    row = {k: v for k, v in job.items() if k not in {"repo", "target_sha256", "observe_only"}}
    if active(job):
        progress = directory / "progress.json"
        if progress.exists():
            values = read_json(progress)
            row.update({k: values.get(k) for k in ("detail", "current", "total")})
        if job["status"] in {"pausing", "resuming"}:
            gate = Gate(directory)
            if gate.acknowledged() == gate.intent():
                row["status"] = "paused" if job["status"] == "pausing" else "running"
    return row


def spawn(config, job_id, directory):
    # This descriptor stays open across exec. The kernel releases it on worker exit.
    with (directory / "lease").open("a") as lease, (directory / "runner.log").open("ab") as log:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
        command = [
            sys.executable,
            "-IB",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); from lurker_center.runner import run; run(*sys.argv[2:])",
            str(SOURCE),
            str(config),
            job_id,
            str(lease.fileno()),
        ]
        worker = subprocess.Popen(
            command,
            stdin=subprocess.DEVNULL,
            stdout=log,
            stderr=log,
            pass_fds=(lease.fileno(),),
            start_new_session=True,
            umask=0o077,
        )
    threading.Thread(target=worker.wait, daemon=True).start()


class Center(Workspace):
    def __init__(self, config, *, repo=DEFAULT_REPO, commit="HEAD"):
        super().__init__(config)
        self.repo = Path(repo).resolve() if repo is not None else None
        self.commit = commit

    def _save(self, site, jobs):
        atomic_json(self.state(site) / "jobs.json", jobs)

    def _advance(self, site, jobs):
        """Must hold the site transaction from admission through descriptor handoff."""
        directory = self.state(site)
        changed = False
        for job in jobs.values():
            if active(job) and not owns_lease(directory / job["id"]):
                finish(
                    job,
                    "interrupted",
                    "Coordinator lost. Inspect the operation before retrying.",
                    lock_retained=job["kind"] != "doctor",
                    can_reconnect=worker_request_exists(site, job),
                )
                changed = True
        slots = site.parallel_hosts - sum(active(job) for job in jobs.values())
        for job in sorted(jobs.values(), key=lambda item: (item["created_at"], item["order"])):
            if slots <= 0:
                break
            if job["status"] != "queued":
                continue
            changed = True
            host = site.hosts.get(job["host"])
            if host is None or fingerprint(host) != job["target_sha256"]:
                finish(
                    job, "blocked", "Host settings changed while queued. Review them and submit a new run."
                )
                continue
            job.update(status="running", started_at=now(), detail="Starting coordinator")
            self._save(site, jobs)
            try:
                spawn(self.path, job["id"], directory / job["id"])
                slots -= 1
            except OSError as error:
                finish(job, "failed", f"Cannot start coordinator: {error}")
        if changed:
            self._save(site, jobs)

    def snapshot(self):
        with self.transaction() as site:
            jobs = self.jobs(site)
            self._advance(site, jobs)
            rows = [visible(job, self.state(site) / job["id"]) for job in jobs.values()]
            return {
                "hosts": [host_record(host) for host in site.hosts.values()],
                "jobs": sorted(rows, key=lambda row: (row["created_at"], -row["order"]), reverse=True),
                "profiles": list(HOST_IDS),
                "revision": site.sha256,
                "parallel_hosts": site.parallel_hosts,
                "source": self.commit,
            }

    def submit(self, kind, hosts, *, upgrade=False, expected=None):
        """Admit an explicit host set atomically. An empty selection never means all."""
        with self.transaction() as site:
            if expected is not None and expected != site.sha256:
                raise ValueError("Inventory changed. Check the selection and try again.")
            if kind not in KINDS or type(upgrade) is not bool or (kind == "doctor" and upgrade):
                raise ValueError("Invalid job type or upgrade option")
            if hosts != "all" and not (isinstance(hosts, list) and all(isinstance(h, str) for h in hosts)):
                raise ValueError("Select a list of hosts or all hosts")
            selected = site.selected(None if hosts == "all" else hosts)
            jobs = self.jobs(site)
            self._advance(site, jobs)
            return self._enqueue(site, jobs, kind, selected, upgrade)

    def _enqueue(self, site, jobs, kind, selected, upgrade, previous=None):
        busy = {job["host"] for job in jobs.values() if job["status"] not in TERMINAL}
        for host in selected:
            if host.id in busy:
                raise ValueError(f"{host.id} already has an active job")
        repo, commit = None, None
        if kind == "setup":
            if not previous and self.repo is None:
                raise ValueError("Pass --repo with the Lurker product checkout to run setup")
            repo = previous["repo"] if previous else str(self.repo)
            revision = previous["commit"] if previous else self.commit
            try:
                commit = git(repo, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}")
            except (OSError, subprocess.CalledProcessError) as error:
                raise ValueError(f"Cannot resolve setup revision {revision} in {repo}") from error
        private_directory(site.output_root)
        private_directory(setup_base(site))
        base = private_directory(self.state(site))
        run_id = uuid.uuid4().hex
        submitted_at = now()
        submitted = []
        for index, host in enumerate(selected):
            identifier = operation_id()
            (base / identifier).mkdir(mode=0o700)
            job = {
                "id": identifier,
                "run_id": run_id,
                "order": index,
                "host": host.id,
                "platform": host.profile_id,
                "ssh": host.ssh,
                "user": host.user,
                "port": host.port,
                "target_sha256": fingerprint(host),
                "kind": kind,
                "upgrade": upgrade,
                "repo": repo,
                "commit": commit,
                "status": "queued",
                "detail": "Waiting for a slot",
                "created_at": submitted_at,
                "started_at": None,
                "finished_at": None,
                "attempt": previous["attempt"] + 1 if previous else 1,
                "retry_of": previous["id"] if previous else None,
                "current": None,
                "total": None,
                "lock_retained": False,
                "can_reconnect": False,
            }
            jobs[identifier] = job
            submitted.append(job)
        self._save(site, jobs)
        self._advance(site, jobs)
        return [visible(job, base / job["id"]) for job in submitted]

    def control(self, identifier, action):
        with self.transaction() as site:
            jobs = self.jobs(site)
            self._advance(site, jobs)
            if identifier not in jobs:
                raise ValueError("Unknown job")
            job = jobs[identifier]
            directory = self.state(site) / identifier
            status = visible(job, directory)["status"]
            if action == "reconnect" and status in RETRYABLE and job.get("can_reconnect"):
                return self._reconnect(site, jobs, job, directory)
            if action == "retry" and status in RETRYABLE:
                if job.get("can_reconnect"):
                    raise ValueError("Reconnect to the existing worker before retrying.")
                (host,) = site.selected(job["host"])
                if fingerprint(host) != job["target_sha256"]:
                    raise ValueError("Host settings have changed. Start a new job for the updated target.")
                return self._enqueue(site, jobs, job["kind"], [host], job["upgrade"], job)[0]
            if status in TERMINAL or status == "aborting":
                raise ValueError(f"Cannot {action} a {status} job")
            if action == "pause" and status in {"queued", "running", "resuming"}:
                if active(job):
                    self._send(directory, job, "pause", "pausing")
                else:
                    job.update(status="paused", detail="Paused before dispatch")
            elif action == "resume" and status in {"paused", "pausing"}:
                if active(job):
                    self._send(directory, job, "run", "resuming")
                else:
                    job.update(status="queued", detail="Waiting for a slot")
            elif action == "abort":
                if active(job):
                    self._send(directory, job, "abort", "aborting")
                else:
                    finish(job, "aborted", "Aborted before dispatch")
            else:
                raise ValueError(f"Cannot {action} a {status} job")
            self._save(site, jobs)
            self._advance(site, jobs)
            return visible(job, directory)

    def _reconnect(self, site, jobs, job, directory):
        (host,) = site.selected(job["host"])
        if fingerprint(host) != job["target_sha256"] or not worker_request_exists(site, job):
            raise ValueError("Reconnection requires the original host and setup request")
        if any(other["host"] == host.id and other["status"] not in TERMINAL for other in jobs.values()):
            raise ValueError(f"{host.id} already has an active job")
        if sum(active(other) for other in jobs.values()) >= site.parallel_hosts:
            raise ValueError("No free coordinator slot. Retry when a job finishes.")
        # Preserve the operation ID, original start time and last control intent.
        intent = Gate(directory).intent()["action"]
        status = {"run": "running", "pause": "pausing", "abort": "aborting"}[intent]
        previous = dict(job)
        job.update(
            status=status,
            detail="Reconnecting to the original worker",
            observe_only=True,
            finished_at=None,
            can_reconnect=False,
            code=None,
        )
        self._save(site, jobs)
        try:
            spawn(self.path, job["id"], directory)
        except OSError:
            jobs[job["id"]] = previous
            self._save(site, jobs)
            raise
        return visible(job, directory)

    @staticmethod
    def _send(directory, job, action, status):
        gate = Gate(directory)
        gate.send(action, gate.intent()["sequence"] + 1)
        job["status"] = status

    def issues(self, identifier):
        """Keep detailed diagnoses out of the queue and read only the requested report."""
        site = self.site()
        job = self.jobs(site).get(identifier)
        if job is None:
            raise ValueError("Unknown job")
        if job["status"] not in RETRYABLE:
            return []
        return unmet_checks(operation_root(site, job) / "results.json", job["host"])

    def logs(self, identifier, *, before=None, after=None):
        """Return a bounded, pageable slice of this job's own log."""
        site = self.site()
        jobs = self.jobs(site)
        if identifier not in jobs:
            raise ValueError("Unknown job")
        if before is not None and after is not None:
            raise ValueError("Specify only one log offset")
        if any(value is not None and (type(value) is not int or value < 0) for value in (before, after)):
            raise ValueError("Invalid log offset")
        job = jobs[identifier]
        path = operation_root(site, job) / "process.log"
        if not path.exists():
            path = self.state(site) / identifier / "runner.log"
        if not path.exists():
            return {"text": "", "start": 0, "end": 0, "more": False}
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError("Invalid job log")
            if after is None:
                end = info.st_size if before is None else min(before, info.st_size)
                start = max(0, end - CHUNK)
            else:
                start = after if after <= info.st_size else 0
                end = min(start + CHUNK, info.st_size)
            stream.seek(start)
            data = stream.read(end - start)
            end = start + len(data)
            # Avoid splitting a UTF-8 character between pages in either direction.
            # Limit the scan even if a subprocess writes malformed bytes.
            if end < info.st_size:
                for _ in range(min(3, len(data))):
                    following = stream.read(1)
                    if not following or following[0] & 0xC0 != 0x80:
                        break
                    data = data[:-1]
                    end -= 1
                    stream.seek(end)
            if start:
                for byte in data[:3]:
                    if byte & 0xC0 != 0x80:
                        break
                    start += 1
                    data = data[1:]
            return {
                "text": clean(data.decode(errors="replace")),
                "start": start,
                "end": end,
                "more": end < info.st_size,
            }
