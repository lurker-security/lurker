"""Run one fixed native Build stage and retain its first failed check."""

from contextlib import suppress
from pathlib import Path
import re
import time

from lurker_build.common.assertions import compare
from lurker_build.common.commands import execute, utc_now
from lurker_build.common.control import Control
from lurker_build.common.records import atomic_bytes, atomic_json, json_bytes, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.common.validation import slug, timestamp


RELEASE_SECONDS = 45 * 60


class BuildStopped(Exception):
    def __init__(self, status, problem):
        super().__init__(problem)
        self.status = status


def redact(value):
    value = re.sub(r'(?i)(https?://)[^/\s@]+@', r'\1[redacted]@', value)
    value = re.sub(r'(?i)(authorization\s*:\s*)[^\r\n]+', r'\1[redacted]', value)
    return re.sub(r'(?i)((?:password|passphrase|token|secret|api[_-]?key)\s*[=:]\s*)[^\s&]+',
                  r'\1[redacted]', value)


class Stage:
    def __init__(self, job, name, recipe, deadline):
        self.prefix = slug(name.lower())
        self.work = private_directory(Path(job) / "work" / self.prefix)
        self.result_root = private_directory(Path(job) / "output")
        self.recipe, self.deadline = recipe, deadline
        self.original = json_bytes(recipe)
        self.beginning = time.monotonic()
        self.evidence, self.retained = [], []
        self.cleanup, self.artifact_sha256 = "not-needed", None
        self.record = {"stage": name, "commands": [], "checks": [], "logs": [], "status": "RUNNING"}
        self.stop = None
        self.control = Control(job)

    def guard(self):
        if self.stop:
            raise self.stop
        if self.control.checkpoint(self.seconds_left) == "abort":
            raise BuildStopped("ABORTED", "Aborted by operator")
        if json_bytes(self.recipe) != self.original:
            raise ValueError("Build recipe changed during execution")

    def block(self, reason, probe):
        self.guard()
        self.add_evidence("prerequisite", probe)
        problem = str(probe.get("capability", reason))
        if detail := probe.get("error") or probe.get("problem"):
            problem += " — " + redact(str(detail))[:2048]
        self.stop = BuildStopped("BLOCKED", problem)
        raise self.stop

    def add_evidence(self, label, value):
        path = self.work / "observations" / (slug(label) + ".json")
        if path.exists():
            raise ValueError("duplicate Build observation")
        atomic_json(path, value)
        if label == "macos-build-commands":
            for command in value.values():
                if command.get("exit"):
                    self.record["failed_logs"] = list(command["logs"].values())
                    break
        if label in {"native-package-audit", "macos-distribution-result"} and value.get("error"):
            detail = redact(str(value["error"]))[:4096]
            self.record["audit_error"] = detail
            self.add_log(label, detail.encode())

    def add_log(self, label, data):
        name = "logs/" + self.prefix + "-" + slug(label) + ".txt"
        path = self.result_root / name
        if path.exists():
            raise ValueError("duplicate Build log")
        atomic_bytes(path, redact(data.decode("utf-8", errors="replace")).encode())
        self.record["logs"].append({"path": name, "sha256": sha256_file(path), "bytes": path.stat().st_size})
        return name

    def seconds_left(self):
        stage = self.recipe["timeout_seconds"] - (time.monotonic() - self.beginning)
        remaining = min(stage, (timestamp(self.deadline) - utc_now()).total_seconds())
        if remaining < 1:
            raise BuildStopped("ERROR", "Build stage deadline expired")
        return int(remaining)

    def operation(self, label, argv, cwd, environment, timeout_seconds=None, control_input=None):
        self.guard()
        if self.retained:
            raise ValueError("cannot launch another command with an unresolved child")
        remaining = self.seconds_left()
        release = self.prefix in {"b04", "b05"}
        command = self.work / slug(label)
        if not release:
            with suppress(OSError):
                index = ("b01", "b02", "b03", "r05").index(self.prefix) if self.prefix in {"b01", "b02", "b03", "r05"} else 0
                atomic_json(self.result_root.parent / "progress.json", {
                    "stage": self.prefix, "command": label, "detail": f"{self.prefix.upper()} · {label}",
                    "current": index, "total": 4})
        else:
            with suppress(OSError):
                atomic_json(self.result_root.parent / "progress.json", {
                    "stage": self.prefix, "command": label,
                    "detail": ("Build" if self.prefix == "b04" else "Package") + " · " + label.replace("-", " "),
                    "current": 0 if self.prefix == "b04" else 1, "total": 2})
        result = execute(argv, cwd, environment, command, min(timeout_seconds or remaining, remaining),
                         self.deadline, control_input, stop_on_timeout=True, build=True, control=self.control)
        if result["retained"]:
            self.cleanup = "unknown"
            self.retained.append({"kind": "process", **result["process"], "operation": label})
        log = self.add_log(label, Path(result["log"]).read_bytes())
        self.record["commands"].append({"label": label, "argv": [redact(arg) for arg in argv],
                                        "exit": result["exit"], "duration_ms": result["duration_ms"], "log": log})
        if result["status"] == "aborted":
            raise BuildStopped("ABORTED", "Aborted by operator")
        if result["status"] == "control-error":
            raise BuildStopped("ERROR", "Build control failed")
        if result["status"] == "timeout":
            raise BuildStopped("ERROR", f"{label} timed out")
        return result | {"published_log": log}

    def command(self, identifier, argv, cwd, environment, *, observe=None, collect=None, control_input=None):
        result = self.operation(identifier, argv, cwd, environment, control_input=control_input)
        if collect:
            collect(result)
        observed = observe(result) if observe else result["exit"]
        self.check(identifier, observed, exit_value=result["exit"], duration_ms=result["duration_ms"],
                   log=result["published_log"], failure_reason="timeout" if result["retained"] else "assertion")
        return result

    def check(self, identifier, observed, *, argv=None, exit_value=None, duration_ms=0, log=None, failure_reason="assertion"):
        self.guard()
        checks = self.record["checks"]
        expected = self.recipe["assertions"]
        if len(checks) >= len(expected) or expected[len(checks)]["id"] != identifier:
            raise ValueError("unexpected Build assertion " + identifier)
        item = expected[len(checks)]
        if failure_reason == "timeout" or self.retained:
            status = "ERROR"
        else:
            status = "PASS" if compare(item["comparison"], item["expected"], observed) else "FAIL"
        checks.append(item | {"observed": observed, "status": status, "exit": exit_value,
                              "duration_ms": duration_ms, "log": log})
        if status != "PASS":
            problem = identifier
            if identifier in {"native-build-exit", "native-package-exit"} and exit_value:
                problem += f" (exit {exit_value})"
                paths = self.record.get("failed_logs") or [log]
                for item in reversed(self.record["logs"]):
                    if item["path"] in paths and item["bytes"]:
                        try:
                            with (self.result_root / item["path"]).open("rb") as stream:
                                stream.seek(max(0, item["bytes"] - 2048))
                                problem += " — " + stream.read(2048).decode(errors="replace").strip()
                        except OSError:
                            problem += " — failed command log unavailable"
                        break
            if identifier in {"native-package-valid", "staged-manifest-valid"} and self.record.get("audit_error"):
                problem += " — " + self.record["audit_error"]
            self.stop = BuildStopped(status, problem)
            raise self.stop
        return observed

    def run(self, action):
        try:
            action(self)
            self.guard()
            if len(self.record["checks"]) != len(self.recipe["assertions"]):
                raise BuildStopped("ERROR", "incomplete Build assertions")
            if self.retained or self.cleanup in {"unknown", "retained"}:
                raise BuildStopped("ERROR", "unresolved Build resources")
            self.record["status"] = "PASS"
        except BuildStopped as error:
            self.record.update(status=error.status, problem=redact(str(error)))
            raise
        except Exception as error:
            self.record.update(status="ERROR", problem=redact(str(error)))
            raise
        finally:
            self.record.update(cleanup=self.cleanup, duration_ms=int((time.monotonic() - self.beginning) * 1000))
            atomic_json(self.work / "stage.json", self.record)
