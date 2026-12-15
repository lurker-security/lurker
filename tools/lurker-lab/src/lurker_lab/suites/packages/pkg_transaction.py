"""Fixed administrator preparation for a protected native BSD PKG transaction."""

import inspect

from .pkg_program import AUDITOR_SOURCE


class NativeProbeTimeout(Exception):
    def __init__(self, activity):
        super().__init__("native package prerequisite probe exceeded its deadline")
        self.activity = activity


def prepare_pkg(data):
    # Runs with OS Python -I -S. Every referenced auditor function is embedded.
    import fcntl
    import os
    import platform
    import shutil
    import subprocess
    import tempfile

    def require(condition, message):
        if not condition:
            raise ValueError(message)

    fields(data, "schema action transaction lock candidate")
    require(os.geteuid() == 0 and type(data["schema"]) is int and data["schema"] == 1 and data["action"] == "prepare", "invalid administrator PKG preparation")
    require(isinstance(data["transaction"], str) and re.fullmatch(r"[a-f0-9]{32}", data["transaction"]), "invalid PKG transaction identity")
    candidate, owner = data["candidate"], data["lock"]
    fields(candidate, "package sha256 bytes files version abi altabi system osreldate dependencies")
    fields(owner, "schema token operation machine boot uid host_id")
    require(type(owner["schema"]) is int and owner["schema"] == 1 and isinstance(owner["token"], str)
            and re.fullmatch(r"[a-f0-9]{32}", owner["token"]) and type(owner["uid"]) is int and owner["uid"] > 0, "invalid PKG machine lock")
    require(candidate["system"] in {"FreeBSD", "DragonFly"} and platform.system() == candidate["system"]
            and owner["host_id"] == {"FreeBSD": "freebsd", "DragonFly": "dragonflybsd"}[candidate["system"]], "PKG transaction has a different native platform")
    digest(candidate["sha256"])
    require(type(candidate["bytes"]) is int and 0 < candidate["bytes"] <= 8 * 1024**3, "invalid PKG candidate length")
    validate_files(candidate["files"])
    validate_dependencies(candidate["dependencies"])

    def trusted(value, directory=False):
        path = Path(value)
        for entry in (path, *path.parents):
            info = entry.lstat()
            require(info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode), "unsafe administrator PKG path: " + str(entry))
        require(path.is_dir() if directory else path.is_file(), "administrator PKG path has the wrong type")
        return path

    def directory(value, mode):
        path = Path(value)
        if not path.exists():
            directory(path.parent, 0o755)
            path.mkdir(mode=mode)
            path.chmod(mode)
        return trusted(path, True)

    def save(path, value):
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
            temporary = Path(output.name)
            output.write((json.dumps(value, sort_keys=True) + "\n").encode())
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    active = trusted("/var/db/lurker-lab/active", True)
    require(load_json(trusted(active / "owner.json").read_bytes()) == owner
            and trusted(active / "token").read_text().strip() == owner["token"], "PKG preparation does not own the machine lock")
    if Path("/etc/machine-id").is_file():
        machine = "machine-id:" + trusted("/etc/machine-id").read_text().strip()
    elif Path("/etc/ssh/ssh_host_ed25519_key.pub").is_file():
        key = trusted("/etc/ssh/ssh_host_ed25519_key.pub").read_text().split()
        require(len(key) >= 2, "native machine key is malformed")
        machine = "ssh-key:" + " ".join(key[:2])
    else:
        raise ValueError("native BSD machine identity is unavailable")
    require(owner["machine"] == hashlib.sha256(machine.encode()).hexdigest(), "PKG machine identity changed")
    root = directory("/var/db/lurker-lab/pkg-transactions/" + data["transaction"], 0o700)
    descriptor = os.open(root / "guard", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "a+b") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = root / "claim.json"
        if claim.exists():
            require(load_json(trusted(claim).read_bytes()) == data, "PKG preparation request changed")
        else:
            save(claim, data)
        terminal, intent = root / "prepared.json", root / "prepare.intent.json"
        if terminal.exists():
            result = load_json(trusted(terminal).read_bytes())
            if result["ready"]:
                protected = trusted(result["candidate"])
                require(protected.stat().st_nlink == 1 and protected.stat().st_size == candidate["bytes"]
                        and sha256_file(protected) == candidate["sha256"], "protected PKG candidate changed")
            return result
        require(not intent.exists(), "PKG preparation is uncertain; reconcile its original native process")
        save(intent, {"schema": 1, "worker_pid": os.getpid(), "transaction": data["transaction"]})
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
        counter = 0

        def query(argv):
            nonlocal counter
            counter += 1
            prefix = root / ("prepare-probe-" + str(counter))
            save(prefix.with_suffix(".intent.json"), {"argv": argv})
            output, errors = prefix.with_suffix(".stdout"), prefix.with_suffix(".stderr")
            with output.open("xb") as stdout, errors.open("xb") as stderr:
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                           env=environment, close_fds=True, start_new_session=True)
                save(prefix.with_suffix(".pid.json"), {"pid": process.pid})
                signature = subprocess.run(["/bin/ps", "-p", str(process.pid), "-o", "lstart="], env=environment,
                                           capture_output=True, text=True).stdout.strip() if process.poll() is None else ""
                activity = {"pid": process.pid, "signature": signature, "argv": argv, "operation": str(prefix)}
                save(prefix.with_suffix(".process.json"), activity)
                try:
                    code = process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    _native_children.append(process)
                    raise NativeProbeTimeout(activity)
            require(output.stat().st_size <= 1024**2 and errors.stat().st_size <= 1024**2, "native PKG probe output exceeds its bound")
            result = {"exit": code, "stdout": output.read_text(), "stderr": errors.read_text()}
            save(prefix.with_suffix(".result.json"), result)
            return result

        boot = query(["/sbin/sysctl", "-n", "kern.boottime"])
        require(boot["exit"] == 0 and not boot["stderr"] and boot["stdout"].strip() == owner["boot"], "PKG machine boot changed")
        registered = query(["/usr/local/sbin/pkg", "query", "%n\t%v\t%o\t%p", "lurker"])
        conflicts = [path for path in ("/usr/local/bin/lurker", "/usr/local/bin/lurker-helper", "/usr/local/bin/lurker-desktop",
                                       "/usr/local/libexec/lurker", "/usr/local/share/lurker") if os.path.lexists(path)]
        absent = registered["exit"] == 1 and not registered["stdout"] and not registered["stderr"]
        initial = {"package_absent": absent, "registration": registered, "conflicts": conflicts}
        if not absent or conflicts:
            result = {"schema": 1, "ready": False, "transaction": data["transaction"], "initial": initial,
                      "reason": "initial installation requires a verified export or conflicting paths require restoration data"}
            save(terminal, result)
            return result
        parent = directory("/usr/local/share/lurker-lab/pkg-candidates", 0o755)
        destination = parent / candidate["sha256"]
        if not destination.exists():
            source = Path(candidate["package"])
            require(source.is_absolute(), "PKG candidate source must be absolute")
            stage = Path(tempfile.mkdtemp(prefix=".candidate-", dir=parent))
            try:
                with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), "rb") as incoming:
                    info = os.fstat(incoming.fileno())
                    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner["uid"] and info.st_nlink == 1
                            and info.st_size == candidate["bytes"], "PKG source identity or length changed")
                    with (stage / "candidate.pkg").open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                        outgoing.flush()
                        os.fsync(outgoing.fileno())
                require(sha256_file(stage / "candidate.pkg") == candidate["sha256"], "PKG candidate bytes changed before protected staging")
                (stage / "candidate.pkg").chmod(0o444)
                stage.chmod(0o755)
                descriptor = os.open(stage, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                os.rename(stage, destination)
                descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
        protected = trusted(destination / "candidate.pkg")
        require(protected.stat().st_nlink == 1 and protected.stat().st_size == candidate["bytes"], "protected PKG identity changed")
        audited = inspect_pkg(protected, candidate["sha256"], candidate["files"], candidate["version"], candidate["abi"], candidate["altabi"],
                              candidate["system"], candidate["osreldate"], candidate["dependencies"])
        result = {"schema": 1, "ready": True, "transaction": data["transaction"], "initial": initial,
                  "candidate": str(protected), "sha256": audited["sha256"], "bytes": audited["bytes"]}
        save(terminal, result)
        return result


ROOT_PREPARE = AUDITOR_SOURCE + "\nimport sys\n_native_children=[]\n" + inspect.getsource(NativeProbeTimeout) + "\n" + inspect.getsource(prepare_pkg)
ROOT_PREPARE += '''
try:
 result=prepare_pkg(load_json(sys.stdin.buffer.read(2*1024**2)));code=0
except NativeProbeTimeout as error:
 result={"schema":1,"ready":False,"timed_out":True,"retained":error.activity};code=124
except Exception as error:
 result={"schema":1,"ready":False,"uncertain":True,"error":str(error)};code=1
print(json.dumps(result),flush=True)
raise SystemExit(code)
'''
