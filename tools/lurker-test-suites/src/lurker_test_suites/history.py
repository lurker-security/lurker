"""Durable run metadata and per-host views over the coordinator's evidence.

The center indexes observations. Only a published report can supply a verdict.
Worker credentials, claims, private evidence and raw commands stay in the archive.
"""

import fcntl
import os
import re
import stat
from hashlib import sha256
from pathlib import Path

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.layout import qa_base
from lurker_lab.common.records import (
    atomic_json,
    bounded_regular_file,
    json_bytes,
    load_json,
    read_json,
)
from lurker_lab.common.source import private_directory
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.planning.groups import OPERATIONS
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from lurker_lab.suites.schema import digest

ROUND = re.compile(r"(pilot|round)-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}")
FINISHED = {"passed", "failed", "incomplete", "aborted"}
LOG_LIMIT = 128 * 1024
LOG_SCAN_LIMIT = 8 * 1024 * 1024


def timestamp():
    return utc_text(utc_now())


def printable(value):
    """Never replay terminal escape sequences or ANSI control codes in clients."""
    return "".join(c if c.isprintable() or c in "\t\n" else "�" for c in str(value))


def optional(path, limit=32768):
    try:
        return load_json(bounded_regular_file(path, limit))
    except FileNotFoundError:
        return None


def archive(site, identifier):
    match = ROUND.fullmatch(identifier)
    if not match:
        raise ValueError("Invalid round ID.")
    return qa_base(site) / (match[1] + "s") / identifier


def registry(site):
    return qa_base(site) / "center"


def _recent_lines(stream, end):
    """Read backwards so a busy peer cannot crowd out a quieter host's messages."""
    start = max(0, end - LOG_SCAN_LIMIT)
    partial = b""
    while end > start:
        offset = max(start, end - 65536)
        stream.seek(offset)
        lines = (stream.read(end - offset) + partial).split(b"\n")
        if offset:
            # The first fragment might start in another host's message.
            partial = lines.pop(0)[: LOG_LIMIT + 1]
        yield from reversed(lines)
        end = offset


def log_tail(path, host):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return []
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Unsafe coordinator log.")
        prefix = (host + " ").encode()
        lines = []
        remaining = LOG_LIMIT
        for line in _recent_lines(stream, info.st_size):
            if not line.startswith(prefix):
                continue
            if len(line) > remaining:
                if not lines:
                    lines.append(printable(line[:remaining].decode("utf-8", "replace")) + "…")
                break
            lines.append(printable(line.decode("utf-8", "replace")))
            remaining -= len(line) + 1
            if len(lines) == 250 or remaining <= 0:
                break
    return lines[::-1]


def _status(summary, cases):
    if summary["verdict"] == "FAIL" or any(row["status"] == "FAIL" for row in cases):
        return "failed"
    if any(row["reason"] == "round-aborted" for row in cases):
        return "aborted"
    if summary["verdict"] == "PASS":
        return "passed"
    return "incomplete"


def summarize(summary, rows, files, cutoff):
    cases = []
    for row in rows:
        item = {
            key: row.get(key)
            for key in (
                "key",
                "id",
                "title",
                "status",
                "reason",
                "first_step",
                "detail",
                "diagnosis",
                "duration_ms",
                "cleanup",
            )
        }
        item["operation"] = row["id"] in OPERATIONS
        item["log"] = files[row["log"]] if row.get("log") else None
        cases.append(item)
    # A preflight block or a configured exclusion can appear even if the worker never started.
    completed = sum(
        bool(row.get("receipt_sha256")) and row["status"] in {"PASS", "FAIL", "BLOCKED", "NOT APPLICABLE"}
        for row in rows
    )
    issue = next(
        (
            row
            for status in ("FAIL", "ERROR", "BLOCKED", "NOT RUN")
            for row in cases
            if row["status"] == status
        ),
        None,
    )
    return cases, {
        "status": _status(summary, rows),
        "counts": summary["counts"],
        "completed": completed,
        "cleanup": summary["cleanup"],
        "started": summary.get("started"),
        "ended": summary.get("ended") or cutoff,
        "message": (issue["diagnosis"] or issue["detail"] or issue["first_step"] or issue["reason"])
        if issue
        else "",
    }


class Run:
    def __init__(self, site, identifier, *, staging=None):
        self.root = archive(site, identifier)
        self.directory = registry(site) / identifier
        if staging:
            self.root = staging / self.root.parent.name / identifier
            self.directory = staging / "center" / identifier
        self.launch = self.root / "launch"
        self.id = identifier

    @property
    def request(self):
        value = load_json(bounded_regular_file(self.directory / "run.json", 8 * 1024 * 1024))
        if value["round"] != self.id or value["schema"] != 1:
            raise ValueError("Inconsistent command center record.")
        return value

    def register(self, site, names, campaign, label, selected, retry_of=None):
        """Publish the immutable request only after the planner freezes all inputs."""
        plan = read_json(self.root / "round.json")
        packages = read_json(self.root / "packages.json")
        inventory = read_json(self.root / "inventory.json")
        if plan["round"] != self.id or sorted(site.hosts[name].id for name in names) != plan["hosts"]:
            raise ValueError("Frozen hosts differ from the requested run.")
        jobs = {}
        for name in names:
            host = site.hosts[name]
            rows = [row for row in plan["plan"] if row["host"] == host.id]
            recipes = {row["key"].split("/", 1)[1]: row["recipe_sha256"] for row in rows}
            if not set(selected[name]) <= recipes.keys() or host.ssh != inventory["hosts"][host.id]["ssh"]:
                raise ValueError("Host or selection changed before dispatch.")
            jobs[name] = {
                "target": host.id,
                "ssh": host.ssh,
                "planned": len(rows),
                "selected": selected[name],
                "package": packages[host.id].get("sha256"),
                "recipes": {key: recipes[key] for key in selected[name]},
            }
            if host.id in inventory.get("build_files", []):
                package = packages[host.id]
                jobs[name].update(build_file=Path(package["path"]).name, package_bytes=package["bytes"])
        record = {
            "schema": 1,
            "round": self.id,
            "campaign": campaign,
            "label": label,
            "build": inventory["build"],
            "jobs": jobs,
            "created": plan["created"],
            "deadline": plan["deadline"],
            "suite_commit": plan["suite_commit"],
            "plan_sha256": sha256(json_bytes(plan)).hexdigest(),
            "retry_of": retry_of,
        }
        private_directory(self.directory)
        if (self.directory / "run.json").exists():
            raise ValueError("Round already registered.")
        atomic_json(private_directory(self.launch) / "center.json", {"round": self.id, "schema": 1})
        atomic_json(self.directory / "run.json", record)
        return record

    def acquire(self):
        """Pass the locked descriptor to the child. Process exit always releases the lease."""
        fd = os.open(self.directory / "driver.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_nlink != 1
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise ValueError("Unsafe driver lease.")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BaseException:
            os.close(fd)
            raise

    def running(self):
        try:
            descriptor = self.acquire()
        except BlockingIOError:
            return True
        os.close(descriptor)
        return False

    def fail(self, error):
        atomic_json(self.directory / "error.json", {"time": timestamp(), "message": printable(error)[:1024]})

    def finish(self, result):
        """Retain small host summaries even when normal retention retires a large report."""
        request = self.request
        if (
            result["round"] != self.id
            or result["plan_sha256"] != request["plan_sha256"]
            or result["scope"] != "round"
            or type(result["revision"]) is not int
        ):
            raise ValueError("Report is for a different run.")
        report = self.root / "reports" / str(result["revision"]) / "report"
        manifest = load_json(regular_bytes(report, "manifest.json"))
        files = {item["path"]: item["sha256"] for item in manifest["files"]}
        summaries = {row["host"]: row for row in result["hosts"]}
        finished = self._rows(request)
        for name, job in request["jobs"].items():
            target = job["target"]
            summary = summaries[target]
            rows = [row for row in result["operations"] + result["cases"] if row["host"] == target]
            if len(rows) != job["planned"]:
                raise ValueError("The report omits planned assignments.")
            cases, detail = summarize(summary, rows, files, result["cutoff"])
            atomic_json(self.directory / f"{target}-cases.json", cases)
            local = self.launch / target
            state = optional(local / "state.json", 1024 * 1024) or {}
            retained = (local / "owner.json").exists() and state.get("lock_retained") is not False
            finished[name].update(detail, recovery_required=retained and summary["cleanup"] != "clean")
        atomic_json(
            self.directory / "finished.json",
            {"round": self.id, "revision": result["revision"], "jobs": finished},
        )
        (self.directory / "error.json").unlink(missing_ok=True)

    def _live(self, job, active, error):
        target = job["target"]
        local = self.launch / target
        control = optional(local / "control.json") or {}
        progress = optional(local / "progress.json") or {}
        state = optional(local / "state.json", 1024 * 1024) or {}
        if progress and (
            progress.get("host") != target
            or progress.get("round") != self.id
            or progress.get("planned") != job["planned"]
        ):
            raise ValueError("The progress record belongs to another job.")
        info = {
            "completed": progress.get("completed", 0),
            "current": progress.get("current_key"),
            "updated": progress.get("updated"),
            "last_key": progress.get("last_key"),
            "last_status": progress.get("last_status"),
            "message": state.get("reason", ""),
        }
        preview = optional(local / "host-result.json")
        if preview and preview.get("round") == self.id and preview.get("host") == target:
            if preview.get("manifest"):
                stamp = digest(preview["manifest"])
                current = optional(self.root / "collection" / (target + ".json"))
                if current and current.get("manifest_sha256") == stamp:
                    report = self.root / "hosts" / target / stamp / "report/index.html"
                    info.update(preview["summary"], current=None, report=str(report))
                    info["host_status"] = info.pop("status")
            elif preview["transfer"] != "verified":
                info.update(message=preview["reason"], current=None)
        collecting = bool(
            preview
            or progress.get("completed") == job["planned"]
            or state.get("status") in {"terminal", "blocked", "unavailable", "stopped", "aborted"}
            or (self.root / "collection" / (target + ".json")).exists()
        )
        stopping = control.get("action") == "abort" or (self.launch / "abort.json").exists()
        if not active:
            message = (error or {}).get("message", "Coordinator stopped. Resume collection.")
            if stopping and not collecting:
                if not (local / "launch-intent.json").exists():
                    message = "Stopped before launch. Resume collection to publish results."
                elif (local / "abort-sent.json").exists():
                    message = "The worker received the stop request. Resume collection to verify cleanup."
                else:
                    message = "Stop requested. Resume collection to confirm delivery and cleanup."
            return info | {
                "status": "interrupted",
                "message": message,
                "can_abort": not collecting and not stopping,
            }
        if collecting:
            status = "collecting"
        elif stopping:
            status = "aborting"
        elif control.get("action") == "pause":
            acknowledged = (
                progress.get("paused") == control["generation"] or optional(local / "held.json") == control
            )
            status = "paused" if acknowledged else "pausing"
        elif progress.get("paused"):
            status = "resuming"
        elif progress or (local / "launch-intent.json").exists():
            status = "running"
        else:
            status = "preparing" if (local / "owner.json").exists() else "queued"
        return info | {"status": status}

    def _rows(self, request):
        """A compact projection for the dashboard. Retry still reads the entire frozen request."""
        result = {}
        for name, job in request["jobs"].items():
            row = {
                key: request[key]
                for key in (
                    "round",
                    "build",
                    "campaign",
                    "label",
                    "created",
                    "deadline",
                    "retry_of",
                    "suite_commit",
                )
            }
            row.update(
                id=f"{self.id}.{name}",
                host=name,
                target=job["target"],
                ssh=job["ssh"],
                platform=PLATFORMS[job["target"]],
                planned=job["planned"],
                selected=len(job["selected"]),
                package=job["package"],
            )
            if "build_file" in job:
                row.update(build="manual", build_file=job["build_file"], package_bytes=job["package_bytes"])
            result[name] = row
        return result

    def jobs(self):
        finished = optional(self.directory / "finished.json", 1024 * 1024)
        if not finished:
            rows = self._rows(self.request)
            error = optional(self.directory / "error.json")
            active = self.running()
            for job in rows.values():
                job.update(self._live(job, active, error))
        else:
            if "round" in finished:
                if finished["round"] != self.id:
                    raise ValueError("The published jobs belong to another round.")
                rows = finished["jobs"]
            else:
                # Older records saved only verdicts alongside the original request.
                rows = self._rows(self.request)
                for name, job in rows.items():
                    job.update(finished["jobs"][name])
            report = self.root / "reports" / str(finished["revision"]) / "report/index.html"
            if report.is_file():
                for job in rows.values():
                    job["report"] = str(report)
        return list(rows.values())

    def detail(self, name):
        jobs = self.jobs()
        job = next((j for j in jobs if j["host"] == name), None)
        if not job:
            raise ValueError("Unknown job.")
        target = job["target"]
        cases = []
        if job["status"] in FINISHED:
            cases = read_json(self.directory / f"{target}-cases.json")
        elif job.get("host_status"):
            cases = read_json(self.launch / target / "host-cases.json")
        return job | {
            "log": log_tail(self.directory / "coordinator.log", target),
            "cases": cases,
            "round_hosts": [j["host"] for j in jobs],
        }

    def case_log(self, name, key):
        job = self.detail(name)
        item = next((c for c in job["cases"] if c["key"] == key), None)
        if not item or not item["log"] or "report" not in job:
            raise ValueError("This case has no retained log.")
        stem = sha256(key.encode()).hexdigest()
        prefix = "" if job.get("host_status") else f"hosts/{job['target']}/"
        data = regular_bytes(Path(job["report"]).parent, f"{prefix}logs/{stem}.txt")
        if sha256(data).hexdigest() != item["log"] or not data.startswith((key + "\n").encode()):
            raise ValueError("The case log differs from the verified report.")
        prefix = "[Earlier output truncated]\n" if len(data) > LOG_LIMIT else ""
        return prefix + printable(data[-LOG_LIMIT:].decode("utf-8", "replace"))
