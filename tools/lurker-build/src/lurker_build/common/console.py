"""Terminal progress and durable, plain-text operation logs."""

from collections import Counter
from contextlib import contextmanager, suppress
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sys
import threading
import time
import traceback

from .records import atomic_bytes, atomic_json
from .source import private_directory


_active = None
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
FINAL = {"READY", "PASS", "FAIL", "FAILED", "BLOCKED", "ERROR", "INTERRUPTED", "ABORTED"}
GOOD = {"READY", "PASS"}
LABELS = {"archlinux": "Arch Linux", "opensuse": "openSUSE", "freebsd": "FreeBSD",
          "netbsd": "NetBSD", "openbsd": "OpenBSD", "dragonflybsd": "DragonFly BSD", "macos": "macOS"}


def redact(value):
    value = re.sub(r'(?i)(https?://)[^/\s@]+@', r'\1[redacted]@', value)
    value = re.sub(r'(?i)(authorization\s*:\s*)[^\r\n]+', r'\1[redacted]', value)
    return re.sub(r'(?i)((?:password|passphrase|token|secret|api[_-]?key)["\']?[ \t]*[=:][ \t]*)(?:"[^"\r\n]*"|\'[^\'\r\n]*\'|[^\s&]+)',
                  r'\1[redacted]', value)


def clean(value):
    text = ANSI.sub("", str(value)).replace("\r", "")
    return redact("".join(c for c in text if c in "\n\t" or c.isprintable()))


def cause(value):
    """Keep the full diagnostic in logs and show the useful error line."""
    lines = clean(value).strip().splitlines()
    if not lines:
        return ""
    text = lines[-1].strip() if "Traceback" in str(value) or lines[0].startswith("command failed") else "\n".join(lines)
    missing = re.search(r"getgrgid\(\): gid not found: (\d+)", text)
    if missing:
        return f"Operating-system group {missing[1]} does not exist."
    return text if len(text) < 600 else text[:597] + "..."


def active():
    return _active


@contextmanager
def operation(root, title, hosts, *, json_mode=False):
    global _active
    previous = _active
    output = Output(root, title, hosts, json_mode=json_mode)
    _active = output
    previous_signals = {}
    if threading.current_thread() is threading.main_thread():
        previous_signals = {number: signal.getsignal(number) for number in (signal.SIGINT, signal.SIGTERM)}

        def terminated(signum, frame):
            output.note("WARNING", "Termination requested. Remote workers can still be running. Resume this operation.")
            output.finish(interrupted=True)
            previous_handler = previous_signals[signum]
            if callable(previous_handler):
                previous_handler(signum, frame)
            raise SystemExit(128 + signum)

        for number in previous_signals:
            signal.signal(number, terminated)
    try:
        yield output
    except BaseException as error:
        output.detail("coordinator", traceback.format_exc())
        output.note("WARNING" if isinstance(error, (KeyboardInterrupt, SystemExit)) else "ERROR",
                    cause(error) or type(error).__name__)
        output.finish(interrupted=True)
        raise
    finally:
        if not output.finished:
            output.finish(interrupted=True)
        output.close()
        _active = previous
        for number, handler in previous_signals.items():
            signal.signal(number, handler)


class Output:
    def __init__(self, root, title, hosts, *, json_mode=False):
        self.root = private_directory(root)
        self.title, self.json_mode = title, json_mode
        self.stream = sys.stderr if json_mode else sys.stdout
        self.tty = self.stream.isatty() and os.environ.get("TERM") != "dumb"
        self.colour = self.tty and "NO_COLOR" not in os.environ
        self.rows = {name: {"status": "WAITING", "detail": "Waiting to start"} for name in hosts}
        self.lock = threading.RLock()
        self.started = time.monotonic()
        self.lines = 0
        self.finished = False
        self.stop = threading.Event()
        self.phase = "Check hosts"
        self.phase_done = 0
        self.phase_total = len(self.rows)
        self.notices = []
        self.files = {}
        self.thread = None
        self.detail("coordinator", f"{title}\nOperation {self.root.name}\n")
        self.thread = threading.Thread(target=self._refresh, daemon=True)
        self.thread.start()
        if not self.tty and not json_mode:
            self._write(f"\nLURKER / {title.upper()}\nOperation {self.root.name}\nLogs {self.root}\n")

    def paint(self, value, code):
        return f"\033[{code}m{value}\033[0m" if self.colour else value

    def _write(self, value):
        # A closed console must not stop the operation or its saved report.
        with suppress(OSError, ValueError):
            self.stream.write(value)
            self.stream.flush()

    def _erase(self):
        if self.lines:
            self._write(f"\033[{self.lines}A\r\033[J")
            self.lines = 0

    def detail(self, host, value, *, include_host=True):
        text = clean(value)
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self.lock:
            prefix = f"\n[{stamp}] {host}\n"
            paths = [self.root / "process.log"]
            if include_host and host in self.rows:
                paths.append(private_directory(self.root / "hosts" / host) / "host.log")
            for path in paths:
                with path.open("a", encoding="utf-8") as stream:
                    stream.write(prefix + text + ("" if text.endswith("\n") else "\n"))
                path.chmod(0o600)

    def progress(self, host, detail, *, status="RUNNING", current=None, total=None):
        with self.lock:
            if host not in self.rows:
                self.detail(host, detail)
                return
            message = clean(detail)
            values = dict(status=status.upper(), detail=message.splitlines()[0] if message else "",
                          current=current, total=total)
            if all(self.rows[host].get(key) == value for key, value in values.items()):
                return
            self.rows[host].update(values)
            self.detail(host, f"{status.upper()}  {detail}")
            atomic_json(self.root / "hosts" / host / "state.json",
                        values | {"updated": datetime.now(timezone.utc).isoformat(timespec="seconds")})
            if not self.tty and not self.json_mode:
                label = LABELS.get(host, host.title())
                self._write(f"  {label:<15} {status.upper():<11} {cause(detail)}\n")

    def stage(self, name, completed=0, total=None):
        with self.lock:
            self.phase, self.phase_done = name, completed
            self.phase_total = len(self.rows) if total is None else total

    def checked(self, host, message):
        with self.lock:
            self.phase_done += 1
            self.progress(host, message, status="CHECKED")

    def note(self, level, text, host="coordinator"):
        text = clean(text)
        with self.lock:
            if (level, host, text) in self.notices:
                return
            self.notices.append((level, host, text))
            self.detail(host, f"{level}  {text}")
            if not self.json_mode:
                self._erase()
                colour = "31" if level == "ERROR" else "33" if level == "WARNING" else "36"
                self._write(f"\n{self.paint(level, colour)}  {host}\n" +
                            "\n".join("  " + line for line in text.splitlines()) + "\n")

    def record(self, host, record):
        # A native receipt can span megabytes. Keep the diagnostics at the
        # host log's tail and put the full structured record in process.log.
        self.detail(host, json.dumps(record, indent=2, ensure_ascii=False, default=str),
                    include_host="stages" not in record)
        for stage in record.get("stages", []):
            checks = stage.get("checks", [])
            passed = sum(check.get("status") == "PASS" for check in checks)
            counts = f"  {passed}/{len(checks)} checks passed" if checks else ""
            self.detail(host, f"{stage.get('stage', 'Stage')}  {stage['status']}{counts}")
        if (record.get("package") or {}).get("path"):
            self.detail(host, "Package  " + record["package"]["path"])
        rows = record.get("checks") or record.get("receipt", {}).get("capabilities", [])
        status = record.get("status", "ERROR").upper()
        good = sum(row.get("status") == "ready" for row in rows)
        detail = f"{good}/{len(rows)} checks ready" if rows else cause(record.get("reason") or record.get("problem") or status)
        if not rows and record.get("stages") and not record.get("problem"):
            stages = record["stages"]
            passed = sum(stage.get("status") == "PASS" for stage in stages)
            detail = f"{passed}/{len(stages)} stages passed"
        self.progress(host, detail, status=status, current=good if rows else None, total=len(rows) or None)
        reason = record.get("reason") or record.get("problem") or record.get("receipt", {}).get("reason")
        if reason:
            message = cause(reason)
            if record.get("step"):
                message = "Step      " + record["step"] + "\nCause     " + message
            self.note("ERROR" if status in {"FAIL", "FAILED", "ERROR"} else "WARNING", message, host)
        for row in rows:
            if row.get("status") == "ready":
                continue
            name = row.get("name") or row.get("id", "Check")
            found = row.get("found", row.get("observed", "Unknown"))
            expected = row.get("required", row.get("expected"))
            parts = [f"{name} — {row.get('status', 'unknown').upper()}"]
            if expected is not None:
                parts.append("Required  " + clean(json.dumps(expected, ensure_ascii=False) if isinstance(expected, (dict, list)) else expected))
            parts.append("Observed  " + clean(json.dumps(found, ensure_ascii=False) if isinstance(found, (dict, list)) else found))
            if row.get("action"):
                parts.append("Action    " + row["action"])
            self.note("WARNING", "\n".join(parts), host)
        if record.get("lock_retained"):
            self.note("WARNING", "Host lock retained. Resume or recover the owning operation before starting new work.", host)
        if record.get("collection_error"):
            self.note("WARNING", "Output collection failed. " + cause(record["collection_error"]), host)

    def watch(self, host, path):
        with self.lock:
            self.files[(host, Path(path))] = 0

    def _local_logs(self, *, final=False):
        for (host, path), offset in list(self.files.items()):
            if path.is_symlink() or not path.is_file():
                continue
            with path.open("rb") as source:
                if source.seek(0, 2) < offset:
                    offset = 0
                source.seek(offset)
                while data := source.read(256 * 1024):
                    self.files[(host, path)] = source.tell()
                    text = data.decode("utf-8", errors="replace")
                    self.detail(host, f"--- {path.name} ---\n" + text)
                    tasks = re.findall(r"TASK \[(.*?)\]", text)
                    if tasks and self.rows[host]["status"] not in FINAL:
                        self.rows[host]["detail"] = "Packages · " + tasks[-1]
                    if not final:
                        break

    def _refresh(self):
        while not self.stop.wait(0.2):
            with self.lock:
                self._local_logs()
                self._draw()

    def _draw(self):
        if not self.tty or self.finished:
            return
        width = max(50, min(110, shutil.get_terminal_size((90, 30)).columns - 2))
        elapsed = max(0, int(time.monotonic() - self.started))
        ratio = self.phase_done / self.phase_total if self.phase_total else 0
        bars = max(10, width - 47)
        filled = min(bars, int(ratio * bars))
        bar = self.paint("━" * filled, "36") + self.paint("·" * (bars - filled), "90")
        lines = [self.paint("LURKER / " + self.title.upper(), "1;36") + f"  ·  {elapsed // 60:02d}:{elapsed % 60:02d}",
                 self.paint(f"Operation {self.root.name}", "90"), "",
                 f"{self.phase:<18} {bar}  {self.phase_done}/{self.phase_total}", "",
                 self.paint(f"{'HOST':<16} {'STATUS':<12} PROGRESS", "1;90")]
        for host, row in self.rows.items():
            status = row["status"]
            colour = "32" if status in GOOD else "31" if status in {"FAIL", "FAILED", "ERROR"} else "33" if status == "BLOCKED" else "36"
            detail = row["detail"].splitlines()[0] if row["detail"] else ""
            if row.get("total"):
                complete = min(8, int(8 * row.get("current", 0) / row["total"]))
                detail = "━" * complete + "·" * (8 - complete) + "  " + detail
            label = LABELS.get(host, host.title())
            available = max(8, width - 30)
            detail = detail[:available - 1] + "…" if len(detail) > available else detail
            lines.append(f"{label:<16} {self.paint(f'{status:<12}', colour)} {detail}")
        counts = Counter(row["status"] for row in self.rows.values())
        done = sum(counts[state] for state in FINAL)
        lines.extend(["", self.paint(f"{done}/{len(self.rows)} hosts finished  ·  Full details in process.log", "90"), ""])
        self._erase()
        self._write("\n".join(lines) + "\n")
        self.lines = len(lines)

    def finish(self, *, interrupted=False):
        with self.lock:
            if self.finished:
                return
            self._local_logs(final=True)
            interrupted = interrupted or any(row["status"] not in FINAL for row in self.rows.values())
            if interrupted:
                for row in self.rows.values():
                    if row["status"] not in FINAL:
                        row.update(status="INTERRUPTED", detail="No final result. Resume this operation.")
            counts = Counter(row["status"] for row in self.rows.values())
            ready = sum(counts[state] for state in GOOD)
            failed = sum(counts[state] for state in ("FAIL", "FAILED", "ERROR"))
            blocked = counts["BLOCKED"]
            verdict = ("INTERRUPTED" if interrupted else "FAILED" if failed else "ABORTED" if counts["ABORTED"]
                       else "BLOCKED" if blocked else "SUCCESS")
            elapsed = max(0, int(time.monotonic() - self.started))
            lines = ["LURKER / " + self.title.upper(), f"Operation {self.root.name}",
                     f"Duration  {elapsed // 60}m {elapsed % 60:02d}s", "", "HOST RESULTS", ""]
            for host, row in self.rows.items():
                lines.append(f"{LABELS.get(host, host.title()):<16} {row['status']:<12} {row['detail']}")
            if self.notices:
                lines.extend(["", "ERRORS, WARNINGS AND NOTES", ""])
                for level, host, message in self.notices:
                    lines.extend([f"{level}  {host}", *(f"  {line}" for line in message.splitlines()), ""])
            lines.extend(["", "LOG FILES", f"Details  {self.root / 'process.log'}",
                          f"Hosts    {self.root / 'hosts' / '<host>' / 'host.log'}",
                          f"Summary  {self.root / 'summary.log'}", "",
                          f"{self.title.upper()} {verdict} — {ready} ready, {blocked} blocked, {failed} failed"])
            if counts["ABORTED"]:
                lines[-1] += f", {counts['ABORTED']} aborted"
            text = "\n".join(lines) + "\n"
            atomic_bytes(self.root / "summary.log", text.encode("utf-8"))
            self.detail("coordinator", text)
            self.finished = True
            self._erase()
            if not self.json_mode:
                code = "32" if verdict == "SUCCESS" else "33" if verdict == "BLOCKED" else "31"
                for line in lines:
                    section = line in {"HOST RESULTS", "ERRORS, WARNINGS AND NOTES", "LOG FILES"}
                    self._write((self.paint(line, "1;36") if section else
                                 self.paint(line, "1;" + code) if line == lines[-1] else line) + "\n")

    def close(self):
        self.stop.set()
        if self.thread:
            self.thread.join(timeout=2)
