"""Native noninteractive commands with durable launch intent and fixed deadlines."""

from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time

from lurker_build.common.transport.jobs import process_identity
from lurker_build.common.records import atomic_bytes, atomic_json, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.common.validation import integer, sequence, text, timestamp


TEST_ENVIRONMENT = frozenset({
    "HOME", "USER", "LOGNAME", "PATH", "TMPDIR", "XDG_CACHE_HOME", "PYTHONDONTWRITEBYTECODE",
})
BUILD_ENVIRONMENT = TEST_ENVIRONMENT | {
    "JAVA_HOME", "CARGO_HOME", "RUSTUP_HOME", "CARGO_TARGET_DIR",
    "UV_TOOL_DIR", "UV_TOOL_BIN_DIR", "HOMEBREW_CACHE", "HOMEBREW_LOGS", "MAVEN_OPTS",
    "UV_PYTHON_INSTALL_DIR", "UV_CACHE_DIR", "GOPATH", "GOCACHE", "GOENV", "GOFLAGS", "CGO_ENABLED",
    "CC", "CXX", "AR", "LD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "MAKE", "MAKEFLAGS",
    "LURKER_FREEBSD_LKL_BINARY", "LURKER_FREEBSD_LKL_CLIENT_SOURCE", "LURKER_FREEBSD_LKL_HEADERS",
    "LURKER_FREEBSD_CRYPTO_SOURCE_CACHE", "LURKER_FREEBSD_ABI_PROFILE",
    "LURKER_OPENBSD_LKL_BC", "LURKER_OPENBSD_LKL_ARCHIVE", "LURKER_OPENBSD_LKL_ELF_HEADER",
    "RUSTFLAGS", "RUSTDOCFLAGS", "CARGO_ENCODED_RUSTFLAGS", "PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR",
    "PKG_CONFIG_SYSROOT_DIR", "CMAKE_PREFIX_PATH", "LIBRARY_PATH", "CPATH", "SDKROOT", "MACOSX_DEPLOYMENT_TARGET",
    "PYTHONPYCACHEPREFIX", "LURKER_GO_LICENSE_DIR", "LURKER_BUILD_PROGRESS",
}
_retained = {}
OPENBSD_COMMAND_START = """\
import os
import resource
import sys

resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.execv(sys.argv[1], sys.argv[1:])
"""


def command_environment(environment, *, build=False):
    """Check only explicit inputs. Never publish a rejected value."""
    allowed = BUILD_ENVIRONMENT if build else TEST_ENVIRONMENT
    if not isinstance(environment, dict):
        raise ValueError("Expected a command environment")
    for name, value in environment.items():
        if not isinstance(name, str) or not name.isascii() or not name.isidentifier():
            raise ValueError("Invalid command environment variable name")
        if name not in allowed:
            raise ValueError(f"Command environment contains an unapproved variable {name}")
        if not isinstance(value, str) or "\x00" in value:
            raise ValueError(f"Invalid command environment value for {name}")
    return environment | {"LC_ALL": "C", "LANG": "C", "TZ": "UTC", "TERM": "dumb"}


def check_worker_environment(environment, *, build=False):
    """Check the complete job inputs before any Build or QA stage."""
    command_environment(environment, build=build)
    for name in ("HOME", "PATH", "TMPDIR"):
        if not environment.get(name):
            raise ValueError(f"Missing worker environment variable {name}")
    for name in ("HOME", "TMPDIR"):
        if not Path(environment[name]).is_absolute():
            raise ValueError(f"Expected an absolute path for {name}")
    if any(not Path(entry).is_absolute() for entry in environment["PATH"].split(os.pathsep)):
        raise ValueError("Expected only absolute directories in PATH")


def retained_children():
    """Observe only this worker's retained children; persistent recovery uses the journal."""
    active = []
    for pid, (process, identity) in list(_retained.items()):
        if process.poll() is None:
            active.append(dict(identity))
        else:
            del _retained[pid]
    return active


def utc_now():
    return datetime.now(timezone.utc)


def utc_text(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def stop_group(child):
    """Bound cleanup of a new session while the unreaped child reserves its PID."""
    if child.returncode is not None:
        return False
    try:
        if os.getpgid(child.pid) != child.pid:
            return False
        os.killpg(child.pid, signal.SIGTERM)
        # Deliver pending TERM even when an operator has stopped the group.
        os.killpg(child.pid, signal.SIGCONT)
        # Let native wrappers cancel and reap their own stages before escalation.
        time.sleep(2)
        os.killpg(child.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        # Darwin can return EPERM when TERM already stopped the group.
        # Only a reaped child and ESRCH on the final probe prove cleanup.
        pass
    except OSError:
        return False
    try:
        child.wait(timeout=3)
        os.killpg(child.pid, 0)
    except ProcessLookupError:
        return True
    except (OSError, subprocess.TimeoutExpired):
        pass
    return False


def execute(argv, cwd, environment, root, timeout_seconds, round_deadline, control_input=None, *, stop_on_timeout=False, build=False, control=None):
    """Stop an owned command group on request. Retain unverified processes."""
    sequence(argv, text)
    if not argv or not Path(argv[0]).is_absolute():
        raise ValueError("native command requires an explicitly resolved executable")
    integer(timeout_seconds, 1)
    if control_input is not None and (type(control_input) is not bytes or len(control_input) > 2 * 1024**2):
        raise ValueError("control input must be bounded bytes; credentials use their private terminal adapter")
    actual_env = command_environment(environment, build=build)
    started = utc_now()
    deadline = min(started + timedelta(seconds=timeout_seconds), timestamp(round_deadline))
    remaining = (deadline - started).total_seconds()
    if remaining <= 0:
        raise ValueError("round deadline has passed; no command was launched")
    root = Path(root)
    private_directory(root.parent)
    root.mkdir(mode=0o700)
    intent = {"schema": 1, "argv": argv, "cwd": str(Path(cwd).resolve()), "environment": actual_env,
              "started": utc_text(started), "deadline": utc_text(deadline), "timeout_seconds": timeout_seconds,
              "stdin": "closed" if control_input is None else "private-control-pipe"}
    atomic_json(root / "intent.json", intent)
    launch = argv
    if platform.system() == "OpenBSD":
        # A compiler core file can make the shared checkout appear dirty to
        # later independent cases. Limit only this command and its descendants.
        launch = [sys.executable, "-I", "-S", "-B", "-c", OPENBSD_COMMAND_START, *argv]
    beginning = time.monotonic()
    with (root / "native.log").open("xb") as output:
        process = subprocess.Popen(launch, cwd=cwd, env=actual_env, stdin=subprocess.DEVNULL if control_input is None else subprocess.PIPE, stdout=output,
                                   stderr=subprocess.STDOUT, start_new_session=True, close_fds=True)
        identity = {"pid": process.pid, "signature": process_identity(process.pid, "UTC"), "signature_tz": "UTC"}
        atomic_json(root / "process.json", identity)
        payload = control_input
        try:
            while True:
                left = remaining - (time.monotonic() - beginning)
                if left <= 0:
                    raise subprocess.TimeoutExpired(launch, timeout_seconds)
                # The Unix release wrapper owns a separate compiler session and
                # acknowledges its own pauses. The outer deadline stays live.
                if control and control.update(process, delegate_pause="LURKER_BUILD_PROGRESS" in actual_env) == "abort":
                    exit_value, status = None, "aborted"
                    if not stop_group(process):
                        _retained[process.pid] = (process, identity)
                    break
                try:
                    process.communicate(input=payload, timeout=min(0.25, left) if control else left)
                except subprocess.TimeoutExpired:
                    payload = None  # communicate resumes the original input buffer.
                    if not control:
                        raise
                else:
                    exit_value = process.returncode
                    status = "completed"
                    break
        except subprocess.TimeoutExpired:
            exit_value, status = None, "timeout"
            if not stop_on_timeout or not stop_group(process):
                _retained[process.pid] = (process, identity)
        except (OSError, ValueError) as error:
            # A broken control channel must never orphan a stopped compiler.
            exit_value, status = None, "control-error"
            output.write(f"Build control failed: {error}\n".encode())
            if not stop_group(process):
                _retained[process.pid] = (process, identity)
    # A timeout closes observation. The live child keeps its original output descriptor.
    with (root / "native.log").open("rb") as source:
        observed_bytes = os.fstat(source.fileno()).st_size
        captured = source.read(observed_bytes)
    atomic_bytes(root / "observed.log", captured.decode("utf-8", errors="replace").encode("utf-8"))
    result = {"schema": 1, "status": status, "argv": argv, "exit": exit_value,
              "started": intent["started"], "ended": utc_text(utc_now()), "deadline": intent["deadline"],
              "duration_ms": max(0, int((time.monotonic() - beginning) * 1000)),
              "process": identity, "log": str(root / "observed.log"), "captured_native_bytes": len(captured),
              "retained": process.pid in _retained}
    atomic_json(root / "result.json", result)
    return result


def native_command(journal, label, argv, source, environment, *, capture=False, build=False):
    """Wait for this exact child; the enclosing qualification job owns its limit."""
    environment = command_environment(environment, build=build)
    root = Path(journal) / label
    root.mkdir(mode=0o700)
    atomic_json(root / 'intent.json', {'schema': 1, 'argv': argv, 'cwd': str(source), 'environment': environment})
    with ExitStack() as handles:
        log = handles.enter_context((root / 'native.log').open('xb'))
        errors = handles.enter_context((root / 'stderr.log').open('xb')) if capture else subprocess.STDOUT
        child = subprocess.Popen(argv, cwd=source, env=environment, stdin=subprocess.DEVNULL, stdout=log, stderr=errors, close_fds=True)
        try:
            atomic_json(root / 'process.json', {'pid': child.pid, 'signature': process_identity(child.pid)})
        finally:
            # Do not orphan or kill a child if recording its identity fails.
            exit_value = child.wait()
    output = root / 'native.log'
    result = {'schema': 1, 'exit': exit_value, 'log_sha256': sha256_file(output), 'log_bytes': output.stat().st_size}
    if capture:
        result.update(stderr_sha256=sha256_file(root / 'stderr.log'), stderr_bytes=(root / 'stderr.log').stat().st_size)
    atomic_json(root / 'result.json', result)
    if exit_value:
        raise subprocess.CalledProcessError(exit_value, argv)
    if capture:
        if output.stat().st_size > 16 * 1024**2:
            raise ValueError('native metadata output exceeds its capture limit')
        return output.read_bytes()
    return None
