"""Launch one detached native worker and observe it after SSH interruptions."""

import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

from lurker_build.common import control
from lurker_build.common.layout import prepare_layout, tool_environment_paths
from lurker_build.common.linux_process_birth import linux_process_boot, linux_process_stat
from lurker_build.common.records import atomic_bytes, atomic_json, bounded_regular_file, load_json, read_json, reject_constant, sha256_file, unique_object
from lurker_build.common.source import private_directory


MODULE = "lurker_build.engine.worker"
LEGACY_MODULE = "lurker_lab.build.worker"


def process_identity(pid, signature_tz=None):
    if signature_tz not in (None, "UTC"):
        raise ValueError("unsupported process identity timezone")
    environment = os.environ | {"LC_ALL": "C"}
    if signature_tz is not None:
        environment["TZ"] = signature_tz
    result = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "lstart="], capture_output=True, text=True, timeout=10,
                            env=environment)
    return result.stdout.strip() if result.returncode == 0 else ""


def birth_signature(pid, signature_tz=None):
    if platform.system() != "Linux":
        return process_identity(pid, signature_tz)
    try:
        return f"linux:{linux_process_boot()}:{linux_process_stat(pid)['start_ticks']}"
    except (OSError, ValueError):
        return ""


def live_identity(record):
    signature = record.get("signature")
    if not signature:
        return False
    observe = birth_signature if signature.startswith("linux:") else process_identity
    return observe(record["pid"], record.get("signature_tz")) == signature


def launch_job(root, request_path, request_digest, tools_path, tools_digest, module):
    """The immutable claim precedes Popen. An uncertain launch is retained."""
    root = Path(root)
    if module != MODULE:
        raise ValueError("unknown native worker module")
    request_bytes = Path(request_path).read_bytes()
    if hashlib.sha256(request_bytes).hexdigest() != request_digest or sha256_file(tools_path) != tools_digest:
        raise ValueError("worker input digest mismatch")
    request = json.loads(request_bytes, object_pairs_hook=unique_object, parse_constant=reject_constant)
    expected = {"token": request["token"], "request_sha256": request_digest, "tools_sha256": tools_digest,
                "module": module}
    if root.exists():
        private_directory(root)
        if read_json(root / "claim.json") != expected:
            raise ValueError("worker launch claim differs from the existing operation")
        return observe_job(root)
    environment = None
    assignment = request.get("host")
    if isinstance(assignment, dict) and "temp_root" in assignment.get("roots", {}):
        from lurker_build.common.inventory import Host
        roots = Host(**assignment).resolved_roots(request["identity"]["home"])
        prepare_layout(roots, "temp_root", "cache_root")
        environment = os.environ | tool_environment_paths(roots)
    private_directory(root.parent)
    root.mkdir(mode=0o700)
    atomic_json(root / "claim.json", expected)
    saved_request = root / "request.json"
    atomic_bytes(saved_request, request_bytes)
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from " + module + " import main;raise SystemExit(main())"
    with (root / "worker.log").open("xb") as log:
        process = subprocess.Popen(
            [request["python"], "-I", "-B", "-c", code, str(tools_path), str(saved_request), str(root)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True, close_fds=True, env=environment,
        )
    atomic_json(root / "launcher.json", {"pid": process.pid, "signature": birth_signature(process.pid)})
    return observe_job(root)


def start_worker(root):
    import os
    root = Path(root)
    record = {"pid": os.getpid(), "signature": birth_signature(os.getpid())}
    atomic_json(root / "worker.json", record)
    return record


def observe_claim(root, request_digest, tools_digest, module, request=None):
    root = Path(root)
    if root.exists():
        private_directory(root)
        claim = read_json(root / "claim.json")
        if (claim["request_sha256"], claim["tools_sha256"], claim["module"]) != (
                request_digest, tools_digest, module):
            raise ValueError("worker observation differs from launch claim")
    state = observe_job(root)
    if state["status"] == "running":
        if request is not None:
            control.deliver(root, request)
        state["ack"] = control.read(root, control.ACK)
    return state


def observe_job(root):
    root = Path(root)
    if not root.exists():
        return {"status": "absent"}
    private_directory(root)
    terminal = root / "terminal.json"
    if terminal.exists():
        return {"status": "terminal", "result": read_json(terminal), "root": str(root)}
    worker = root / "worker.json"
    launcher = root / "launcher.json"
    identity_path = worker if worker.exists() else launcher
    if identity_path.exists():
        record = read_json(identity_path)
        try:
            alive = live_identity(record)
        except subprocess.TimeoutExpired:
            if terminal.exists():
                return {"status": "terminal", "result": read_json(terminal), "root": str(root)}
            return {"status": "process-check-pending", "worker": record, "root": str(root),
                    "reason": "native process observation reached its time limit"}
        if alive:
            state = {"status": "running", "worker": record, "root": str(root)}
            try:
                state["progress"] = load_json(bounded_regular_file(root / "progress.json", 8192))
            except (OSError, ValueError):
                pass  # Progress is optional and cannot change process identity.
            return state
        return {"status": "stopped", "worker": record, "root": str(root),
                "reason": "worker process is absent or replaced; ownership requires reconciliation"}
    return {"status": "uncertain", "root": str(root), "reason": "launch claim has no observable worker identity"}


REMOTE = r'''
import hashlib,json,pathlib,sys
tools=pathlib.Path(sys.argv[1])
if hashlib.sha256(tools.read_bytes()).hexdigest()!=sys.argv[2]: raise ValueError('tool digest mismatch')
sys.path.insert(0,str(tools))
action,root=sys.argv[3:5]
if action=='observe-claim' and sys.argv[6]=='lurker_lab.build.worker':
    # Pre-move jobs can only be observed through their original verified archive.
    import zipfile
    with zipfile.ZipFile(tools) as archive: archive.getinfo('lurker_lab/common/transport/jobs.py')
    from lurker_lab.common.transport.jobs import observe_claim
else:
    from lurker_build.common.transport.jobs import launch_job,observe_job,observe_claim
if action=='launch':
    result=launch_job(root,sys.argv[5],sys.argv[6],tools,sys.argv[2],sys.argv[7])
elif action=='control': result=observe_claim(root,sys.argv[6],sys.argv[2],sys.argv[7],json.loads(sys.argv[5]))
elif action=='observe-claim': result=observe_claim(root,sys.argv[5],sys.argv[2],sys.argv[6])
elif action=='observe': result=observe_job(root)
else: raise ValueError('invalid job operation')
print(json.dumps(result))
'''


def remote_job(transport, python, tools_path, tools_digest, action, root, *args, timeout=None):
    options = {} if timeout is None else {"timeout": timeout}
    result = transport.python(python, REMOTE, [tools_path, tools_digest, action, root, *args], **options)
    return json.loads(result.stdout)
