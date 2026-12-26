#!/usr/bin/env python3
"""Native CLI conformance on newly allocated, private disposable fixtures.

No storage operation runs until --binary and --backend are explicitly supplied.
The runner never force-unmounts, detaches devices itself, or repairs storage.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import pty
import re
import select
import signal
import sqlite3
import stat
import subprocess
import sys
import tempfile
import termios
import time

SCHEMA = 1
DIRECTORIES = {"gocryptfs"}
BACKENDS = {"geli", "cgd", "softraid", *DIRECTORIES}
PROMPT = re.compile(
    rb"(?im)(?:^|(?<=\r))[ \t]*(?:(?P<authorization>\[sudo\] |sudo )password"
    rb"|(?:(?:enter|re-enter|confirm|verify|existing|new|confirm new) )?(?:passphrase|password))"
    rb"(?: for [^\r\n]{1,400})?:[ \t]*(?=$|\r)"
)
MAX_TRANSCRIPT = 2 * 1024 * 1024
ECHO_WAIT_TIMEOUT = 5.0
ECHO_STABLE_SECONDS = 0.02


def stop_owned_child(pid):
    """Reap or stop our unreaped child; its PID cannot be reused meanwhile."""
    child, status = os.waitpid(pid, os.WNOHANG)
    if child:
        return status
    os.kill(pid, signal.SIGTERM)
    for _ in range(50):
        child, status = os.waitpid(pid, os.WNOHANG)
        if child:
            return status
        time.sleep(0.1)
    os.kill(pid, signal.SIGKILL)
    return os.waitpid(pid, 0)[1]


def private_text(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text)
        stream.flush()
        os.fsync(stream.fileno())


def atomic_json(path, value):
    temp = path.with_name(path.name + ".tmp")
    private_text(temp, json.dumps(value, indent=2, ensure_ascii=False) + "\n")
    os.replace(temp, path)


def file_hash(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def snapshot(path):
    """Include inode identity as well as bytes; no traversal through symlinks."""
    entries = [path]
    if path.is_dir():
        entries.extend(sorted(path.rglob("*")))
    result = []
    for entry in entries:
        info = entry.lstat()
        if entry.is_symlink():
            data = ("symlink", os.readlink(entry))
        elif entry.is_file():
            data = ("file", info.st_size, file_hash(entry))
        else:
            data = ("directory",)
        result.append((str(entry.relative_to(path.parent)), info.st_dev, info.st_ino, data))
    # CGD parameters are essential separate recovery metadata.
    params = path.with_name(path.name + ".cgdparams")
    if params.exists():
        result.append((params.name, file_hash(params)))
    return result


def redact(data, secrets):
    for secret in secrets:
        if secret:
            data = data.replace(secret.encode(), b"[REDACTED]")
    return data.decode("utf-8", "replace")


def terminal(args, password, timeout, log):
    """Drive real CLI/native password prompts over its own controlling TTY.

    Only the process we forked is signalled on timeout. Its storage is retained
    for investigation; killing a CLI is never treated as successful cleanup.
    """
    pid, master = pty.fork()
    if pid == 0:
        try:
            os.execv(args[0], args)
        except OSError as error:
            try:
                os.write(2, f"Cannot execute CLI: {error.strerror}\n".encode())
            finally:
                os._exit(127)
    transcript = bytearray()
    consumed = 0
    prompts = 0
    deadline = time.monotonic() + timeout
    finished = False
    timed_out = False
    eof = False
    status = None
    pending_prompt = None
    echo_off_since = None
    try:
        while time.monotonic() < deadline:
            ready = [] if eof else select.select([master], [], [], 0.01 if pending_prompt else 0.1)[0]
            if ready:
                try:
                    chunk = os.read(master, 65536)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    chunk = b""
                if not chunk:
                    eof = True
                else:
                    transcript.extend(chunk)
                    if len(transcript) > MAX_TRANSCRIPT:
                        raise RuntimeError("CLI exceeded bounded transcript limit")
                    match = None if pending_prompt else PROMPT.search(transcript[consumed:])
                    if match:
                        # This suite never supplies administrator credentials.
                        if match.group("authorization"):
                            raise RuntimeError("Unexpected authorization prompt; run with the explicit required privilege route")
                        if password is None:
                            raise RuntimeError("Unexpected credential prompt")
                        consumed += match.end()
                        pending_prompt = time.monotonic()
                        echo_off_since = None
            child, status = os.waitpid(pid, os.WNOHANG)
            if child:
                finished = True
                break
            if pending_prompt is not None:
                # cryptsetup may print before tcsetattr(TCSAFLUSH) disables
                # echo and flushes queued input. Prompt text is not readiness.
                now = time.monotonic()
                echo_off = not (termios.tcgetattr(master)[3] & termios.ECHO)
                if echo_off:
                    if echo_off_since is None:
                        echo_off_since = now
                    if now - echo_off_since >= ECHO_STABLE_SECONDS:
                        prompts += 1
                        if prompts > 8:
                            raise RuntimeError("CLI exceeded password prompt limit")
                        os.write(master, password.encode() + b"\n")
                        pending_prompt = None
                        echo_off_since = None
                else:
                    echo_off_since = None
                if pending_prompt is not None and now - pending_prompt >= ECHO_WAIT_TIMEOUT:
                    raise RuntimeError("Credential prompt never disabled terminal echo; no credential sent")
            if eof:
                time.sleep(0.02)
        if not finished:
            timed_out = True
            status = stop_owned_child(pid)
            finished = True
        # Drain already available output after the child has exited.
        while not eof and select.select([master], [], [], 0)[0]:
            try:
                chunk = os.read(master, 65536)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            transcript.extend(chunk)
            if len(transcript) > MAX_TRANSCRIPT:
                raise RuntimeError("CLI exceeded bounded transcript limit")
        if password and password.encode() in transcript:
            raise RuntimeError("CLI exposed a credential in its terminal output")
        return {"exit_code": os.waitstatus_to_exitcode(status), "prompts": prompts,
                "timed_out": timed_out}
    finally:
        if not finished:
            # Direct owned child only, never an inferred PID/session or VM.
            try:
                stop_owned_child(pid)
            except (ProcessLookupError, ChildProcessError):
                pass
        os.close(master)
        private_text(log, redact(bytes(transcript), [password]))


class Suite:
    def __init__(self, options):
        self.options = options
        parent = Path(options.root).resolve(strict=True)
        if not parent.is_dir():
            raise ValueError("--root must name an existing parent directory")
        self.root = Path(tempfile.mkdtemp(prefix="lurker-conformance-", dir=parent))
        self.report_root = self.root
        self.logs = self.report_root / "logs"
        self.logs.mkdir(mode=0o700)
        self.source = self.root / ("vault 密碼 with spaces" if options.backend in DIRECTORIES else "vault 密碼 with spaces.img")
        self.mount_root = self.root
        self.mountpoint = self.mount_root / "mount with spaces"
        self.mountpoint.mkdir(mode=0o700)
        self.other_mount = self.mount_root / "duplicate mount"
        self.other_mount.mkdir(mode=0o700)
        self.password = "  Lurker 密碼 " + os.urandom(18).hex() + "  "
        self.wrong = "  Incorrect " + os.urandom(18).hex() + "  "
        self.payload = os.urandom(65536)
        self.mounted = False
        self.result = {"schema": SCHEMA, "suite": "native-cli-conformance", "status": "running",
                       "backend": options.backend, "cipher": None,
                       "create_filesystem": None, "detection_mode": "explicit",
                       "host": platform.node(), "os": platform.system(), "release": platform.release(),
                       "architecture": platform.machine(), "binary": str(options.binary),
                       "binary_sha256": file_hash(options.binary), "source_commit": options.commit,
                       "root": str(self.root), "privilege_route": "native",
                       "mount_root": str(self.mount_root), "report_root": str(self.report_root),
                       "native_folder_authorization": False,
                       "started": time.time(), "cases": [],
                       "limitations": ["No VM shutdown/fault injection, dependency audit, keyfile, full-home or desktop qualification in this suite"]}
        atomic_json(self.report_root / "owner.json", {"schema": SCHEMA, "pid": os.getpid(), "uid": os.geteuid(), "created": time.time()})
        self.save()

    def save(self):
        atomic_json(self.report_root / "result.json", self.result)

    def args(self, action, *operands):
        return [str(self.options.binary), "--color=never", action, "--method", self.options.backend, *map(str, operands)]

    def cli(self, args, expected=True, password=None):
        name = self.result["cases"][-1]["name"]
        sequence = len(list(self.logs.glob(name + "-*.log")))
        log = self.logs / f"{name}-{sequence}.log"
        outcome = terminal(args, password, self.options.timeout, log)
        self.result["cases"][-1].setdefault("commands", []).append({"argv": args, "log": str(log), **outcome})
        if outcome["timed_out"]:
            raise AssertionError("CLI timed out; owned fixture retained")
        if (outcome["exit_code"] == 0) != expected:
            raise AssertionError(f"Expected {'success' if expected else 'failure'}, got exit {outcome['exit_code']}; {log}")
        return outcome

    def case(self, name, function):
        started = time.monotonic()
        record = {"name": name, "status": "running", "started": time.time()}
        self.result["cases"].append(record)
        self.save()
        try:
            function()
            record["status"] = "passed"
        except Exception as error:
            record.update(status="failed", diagnostic=str(error))
            raise
        finally:
            record["duration_seconds"] = round(time.monotonic() - started, 3)
            self.save()

    def create_args(self):
        args = self.args("create", self.source)
        if self.options.backend not in DIRECTORIES:
            args.extend(["--size", "0.25GiB"])
        return args

    def mount(self, password=None, target=None, expected=True):
        target = target or self.mountpoint
        args = self.args("mount", self.source, target)
        self.cli(args, expected=expected, password=password or self.password)
        if expected:
            if not os.path.ismount(target):
                raise AssertionError("CLI succeeded without a mount at the owned mountpoint")
            self.mounted = target == self.mountpoint

    @property
    def close_action(self):
        return "unmount" if self.options.backend in DIRECTORIES else "close"

    def close(self):
        self.cli(self.close_args())
        if os.path.ismount(self.mountpoint):
            raise AssertionError("CLI reported success but owned mount remains attached")
        self.mounted = False

    def close_args(self):
        return self.args(self.close_action, self.mountpoint)

    def create(self):
        self.cli(self.create_args(), password=self.password)
        if not self.source.exists():
            raise AssertionError("Create succeeded without publishing the owned source")

    def no_overwrite(self):
        before = snapshot(self.source)
        self.cli(self.create_args(), expected=False, password=self.password)
        if snapshot(self.source) != before:
            raise AssertionError("Rejected create modified the existing source")

    def write_workload(self):
        checks = [
            ("utf8-file-fsync", self.write_profile_file),
            ("atomic-rename-and-truncate", self.atomic_workload),
            ("rename-directory-fsync", lambda: self.sync_dir(self.mountpoint)),
            ("sqlite-full-wal", self.write_sqlite_workload),
            ("application-directory-fsync", lambda: self.sync_dir(self.mountpoint)),
        ]
        results = self.result["cases"][-1]["io_checks"] = []
        failures = []
        for name, check in checks:
            record = {"name": name, "status": "passed"}
            try:
                check()
            except (AssertionError, OSError, sqlite3.Error) as error:
                record.update(status="failed", diagnostic=str(error))
                if isinstance(error, OSError):
                    record["errno"] = error.errno
                if isinstance(error, sqlite3.Error):
                    record["sqlite_error"] = getattr(error, "sqlite_errorname", None)
                failures.append(name)
            results.append(record)
        if failures:
            raise AssertionError("Application I/O checks failed for " + ", ".join(failures))

    def write_profile_file(self):
        payload = self.mountpoint / "profile 密碼.bin"
        with payload.open("xb") as stream:
            stream.write(self.payload)
            stream.flush()
            os.fsync(stream.fileno())

    def write_sqlite_workload(self):
        db = sqlite3.connect(self.mountpoint / "browser-profile.sqlite")
        try:
            mode = db.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if mode.lower() != "wal":
                raise AssertionError("SQLite did not enable WAL mode")
            db.execute("PRAGMA synchronous=FULL")
            if db.execute("PRAGMA synchronous").fetchone() != (2,):
                raise AssertionError("SQLite did not enable FULL sync")
            db.execute("CREATE TABLE profile (key TEXT PRIMARY KEY, value BLOB)")
            db.execute("INSERT INTO profile VALUES (?, ?)", ("密碼", self.payload))
            db.commit()
            # Independent connection must see committed WAL data.
            reader = sqlite3.connect(self.mountpoint / "browser-profile.sqlite")
            try:
                if reader.execute("SELECT value FROM profile WHERE key=?", ("密碼",)).fetchone() != (self.payload,):
                    raise AssertionError("Independent WAL reader did not see the committed payload")
            finally:
                reader.close()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            db.close()

    def atomic_workload(self):
        temporary = self.mountpoint / "atomic.tmp"
        published = self.mountpoint / "atomic.data"
        with temporary.open("xb") as stream:
            stream.write(b"initial-long-value")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, published)
        with published.open("r+b") as stream:
            stream.truncate(7)
            stream.flush()
            os.fsync(stream.fileno())
        if published.read_bytes() != b"initial":
            raise AssertionError("Atomic rename/truncation workload did not persist bytes")

    @staticmethod
    def sync_dir(directory):
        descriptor = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def duplicate(self):
        self.mount(target=self.other_mount, expected=False)
        if os.path.ismount(self.other_mount):
            raise AssertionError("Rejected duplicate unexpectedly attached a second mount; retained")
        self.verify()

    def aliased_duplicate(self):
        alias = self.root / "source alias"
        if self.source.is_dir():
            alias.symlink_to(self.source, target_is_directory=True)
        else:
            os.link(self.source, alias)
            params = self.source.with_name(self.source.name + ".cgdparams")
            if params.exists():
                # Missing recovery params must not be the reason an alias fails.
                os.link(params, alias.with_name(alias.name + ".cgdparams"))
        self.cli(self.args("mount", alias, self.other_mount), expected=False, password=self.password)
        if os.path.ismount(self.other_mount):
            raise AssertionError("Aliased source bypassed duplicate attachment protection; retained")
        self.verify()

    def busy(self):
        # The cwd belongs to this child; terminate/wait before any retry.
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)"], cwd=self.mountpoint,
                                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            outcome = self.cli(self.close_args(), expected=False)
            if outcome["exit_code"] == 124:
                raise AssertionError("Busy close did not complete")
            if not os.path.ismount(self.mountpoint):
                raise AssertionError("Busy unmount detached live application storage")
            self.verify()
        finally:
            child.terminate()
            child.wait(timeout=10)

    def verify(self):
        if (self.mountpoint / "profile 密碼.bin").read_bytes() != self.payload:
            raise AssertionError("Durably written profile bytes did not survive")
        db = sqlite3.connect(self.mountpoint / "browser-profile.sqlite")
        try:
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise AssertionError("SQLite integrity check failed")
            if db.execute("SELECT value FROM profile WHERE key=?", ("密碼",)).fetchone()[0] != self.payload:
                raise AssertionError("SQLite committed profile record differs")
        finally:
            # Connection context managers commit/rollback; they do not close.
            # Close explicitly before testing filesystem drain/unmount.
            db.close()
        if (self.mountpoint / "atomic.data").read_bytes() != b"initial":
            raise AssertionError("Renamed/truncated file did not survive")

    def incorrect(self):
        self.mount(password=self.wrong, expected=False)
        if os.path.ismount(self.mountpoint):
            raise AssertionError("Incorrect credential left an attached mount")

    def finish(self):
        self.result["finished"] = time.time()
        self.result["duration_seconds"] = round(self.result["finished"] - self.result["started"], 3)
        self.result["counts"] = {name: sum(c["status"] == name for c in self.result["cases"])
                                 for name in ("passed", "failed", "skipped")}
        self.result["retained"] = True
        self.result["mount_present"] = os.path.ismount(self.mountpoint)
        self.save()

    def run(self):
        try:
            self.result["close_command"] = self.close_action
            for name, function in [
                ("create", self.create), ("no-overwrite", self.no_overwrite), ("unlock", self.mount),
                ("application-io", self.write_workload),
                ("duplicate", self.duplicate), ("aliased-duplicate", self.aliased_duplicate), ("busy", self.busy),
                ("close", self.close), ("wrong-password", self.incorrect),
                ("reopen", self.mount), ("persistence", self.verify), ("reclose", self.close),
            ]:
                self.case(name, function)
            self.result["status"] = "passed"
        except Exception as error:
            self.result.update(status="failed", diagnostic=str(error))
        finally:
            self.finish()
        return self.result


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True, help="Exact CLI artifact; never search PATH")
    backends = BACKENDS | {"luks1"} if platform.system() == "DragonFly" else BACKENDS
    parser.add_argument("--backend", choices=sorted(backends), required=True)
    parser.add_argument("--root", required=True, help="Existing parent for a new private fixture")
    parser.add_argument("--timeout", type=float, default=240)
    parser.add_argument("--commit", help="Source SHA supplied by the verified build coordinator")
    options = parser.parse_args(argv)
    options.binary = options.binary.resolve()
    if not options.binary.is_file() or not os.access(options.binary, os.X_OK):
        parser.error("--binary must name an existing executable artifact")
    if options.timeout <= 0:
        parser.error("--timeout must be positive")
    if options.backend not in DIRECTORIES and os.geteuid() != 0:
        parser.error("Native container tests require running this script as root; it never supplies sudo credentials")
    if options.backend in DIRECTORIES and os.geteuid() == 0:
        parser.error("Userspace directory tests must run as the login user")
    return options


def worker_report(suite):
    """Keep private fixture logs accessible to the original worker after sudo."""
    logs = {}
    for path in sorted(suite.logs.glob("*.log")):
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid():
                raise ValueError("Unexpected campaign log file")
            data = stream.read(MAX_TRANSCRIPT + 1)
            if len(data) > MAX_TRANSCRIPT:
                raise ValueError("Campaign log exceeds the terminal limit")
            logs[path.name] = redact(data, [suite.password, suite.wrong])
    return suite.result | {"logs": logs}


def main(argv=None):
    started = False
    try:
        suite = Suite(parse_args(argv))
        started = True
        result = suite.run()
        print(json.dumps(worker_report(suite)))
        return 0 if result["status"] == "passed" else 1
    except (OSError, ValueError) as error:
        print(json.dumps({"schema": SCHEMA, "status": "error" if started else "blocked", "diagnostic": str(error)}))
        return 3 if started else 2


if __name__ == "__main__":
    sys.exit(main())
