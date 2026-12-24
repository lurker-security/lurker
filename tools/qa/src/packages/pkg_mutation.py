"""Fixed native BSD install, remove, reinstall and initial-state restoration."""

import inspect

from lurker_lab.suites.bsd.bsd_processes import active_references
from lurker_lab.suites.bundles import load_json
from .installed_files import observe_files
from .pkg_program import AUDITOR_SOURCE
from .pkg_transaction import NativeProbeTimeout, prepare_pkg


def pkg_boot_matches(active, trusted, owner, observed, action, native):
    if observed == owner["boot"]:
        return True
    compatible = (native.sysname == "FreeBSD" and action != "install"
                  or native.sysname == "DragonFly" and action in {"probe", "restore"})
    if not compatible:
        return False
    handoff = active / "reboot-handoff"
    if not (handoff / "boot").exists():
        return False
    return (load_json(trusted(handoff / "owner.json").read_bytes()) == owner
            and trusted(handoff / "release").read_text().strip() == native.release
            and trusted(handoff / "boot").read_text().strip() == observed)


def mutate_pkg(data, *, recovery_boot=None):
    import fcntl
    import os
    import subprocess
    import tempfile
    import uuid

    def require(condition, message):
        if not condition:
            raise ValueError(message)

    fields(data, "schema action transaction lock")
    require(os.geteuid() == 0 and type(data["schema"]) is int and data["schema"] == 1, "invalid administrator PKG mutation")
    action = data["action"]
    require(action in {"install", "remove", "reinstall", "restore", "probe"}, "unknown native PKG action")
    require(isinstance(data["transaction"], str) and re.fullmatch(r"[a-f0-9]{32}", data["transaction"]), "invalid native PKG transaction identity")
    root = Path("/srv/build/lurker/protected/lab/pkg-transactions") / data["transaction"]

    def trusted(path):
        for entry in (path, *path.parents):
            info = entry.lstat()
            require(info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode), "unsafe native PKG journal")
        return path

    claim = load_json(trusted(root / "claim.json").read_bytes())
    require(claim["lock"] == data["lock"], "native PKG action has a different machine lock")
    require((root / "prepared.json").exists(), "native PKG preparation is incomplete")
    prepared = prepare_pkg(claim)
    require(prepared["ready"] is True, "initial native PKG installation is not restorable")
    candidate = claim["candidate"]
    package = Path(prepared["candidate"])

    def save(path, value):
        require(not path.exists() and not path.is_symlink(), "native PKG journal record already exists")
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as output:
            temporary = Path(output.name)
            output.write((json.dumps(value, sort_keys=True) + "\n").encode())
            output.flush()
            os.fsync(output.fileno())
        temporary.chmod(0o600)
        os.link(temporary, path)
        temporary.unlink()
        descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "ASSUME_ALWAYS_YES": "yes"}
    with (root / "guard").open("a+b") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        active = Path("/srv/build/lurker/protected/lab/active")
        require(load_json(trusted(active / "owner.json").read_bytes()) == data["lock"], "native PKG machine lock changed")
        terminal = root / (action + ".result.json")
        if action != "probe" and terminal.exists():
            return load_json(trusted(terminal).read_bytes())
        phase = action if action != "probe" else "probe-" + uuid.uuid4().hex
        intent = root / (phase + ".intent.json")
        if intent.exists() or intent.is_symlink():
            require(action == "restore" and not any(root.glob("restore.native.*")),
                    "native PKG action is uncertain; reconcile its original process")
            previous = load_json(trusted(intent).read_bytes())
            fields(previous, "schema action transaction worker_pid")
            require(previous["schema"] == 1 and previous["action"] == action and previous["transaction"] == data["transaction"]
                    and type(previous["worker_pid"]) is int and previous["worker_pid"] > 0,
                    "native PKG restoration has a different original intent")
            # The guarded restore never reached the separately journaled native mutation.
            phase = "restore-preflight-" + uuid.uuid4().hex
            intent = root / (phase + ".intent.json")
        if action in {"remove", "reinstall"}:
            previous = "install" if action == "remove" else "remove"
            path = root / (previous + ".result.json")
            require(path.exists() and load_json(trusted(path).read_bytes())["exit"] == 0, "native PKG action is out of order")
        require(action == "probe" or not (root / "restore.result.json").exists(), "native PKG transaction is already restored")
        save(intent, {"schema": 1, "action": action, "transaction": data["transaction"], "worker_pid": os.getpid()})
        counter = 0

        def query(argv):
            nonlocal counter
            counter += 1
            prefix = root / (phase + "-probe-" + str(counter))
            save(prefix.with_suffix(".intent.json"), {"argv": argv})
            output, errors = prefix.with_suffix(".stdout"), prefix.with_suffix(".stderr")
            with output.open("xb") as stdout, errors.open("xb") as stderr:
                process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr, env=environment,
                                           close_fds=True, start_new_session=True)
                save(prefix.with_suffix(".pid.json"), {"pid": process.pid})
                if candidate["system"] == "FreeBSD" and argv[0] == "/usr/bin/fstat":
                    # A concurrent short-lived ps can invalidate FreeBSD's fstat process scan.
                    try:
                        process.wait(timeout=0.25)
                    except subprocess.TimeoutExpired:
                        pass
                signature = subprocess.run(["/bin/ps", "-p", str(process.pid), "-o", "lstart="], env=environment,
                                           capture_output=True, text=True).stdout.strip() if process.poll() is None else ""
                activity = {"pid": process.pid, "signature": signature, "argv": argv, "operation": str(prefix)}
                save(prefix.with_suffix(".process.json"), activity)
                try:
                    code = process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    _native_children.append(process)
                    raise NativeProbeTimeout(activity)
            require(output.stat().st_size <= 32 * 1024**2 and errors.stat().st_size <= 1024**2, "native PKG observation exceeds its output bound")
            value = {"exit": code, "stdout": output.read_text(), "stderr": errors.read_text()}
            save(prefix.with_suffix(".result.json"), value)
            return value

        def registration():
            return query(["/usr/local/sbin/pkg", "query", "%n\t%v\t%o\t%p", "lurker"])

        def absent(record):
            return record["exit"] == 1 and not record["stdout"] and not record["stderr"]

        def initial_restored(record, files):
            return absent(record) and len(files["missing"]) == files["expected_files"] and not any(
                os.path.lexists(path) for path in ("/usr/local/libexec/lurker", "/usr/local/share/lurker"))

        boot = query(["/sbin/sysctl", "-n", "kern.boottime"])
        require(boot["exit"] == 0 and not boot["stderr"]
                and ((action in {"probe", "restore"} and boot["stdout"].strip() == recovery_boot)
                     or pkg_boot_matches(active, trusted, data["lock"], boot["stdout"].strip(), action, os.uname())),
                "native PKG machine boot changed")
        live = active_references(["/" + name for name in candidate["files"]], query)
        require(not live["processes"], "native PKG executable or mapped-file references remain active")
        observed, before = observe_files(candidate["files"], layout="pkg"), registration()
        if action == "probe":
            result = {"schema": 1, "action": action, "transaction": data["transaction"], "candidate_processes": [],
                      "files": observed, "registration": before, "references": live}
            save(root / (phase + ".result.json"), result)
            return result
        require(not observed["changed"] and not observed["unexpected"], "native candidate files changed before package mutation")
        expected_registration = "lurker\t" + candidate["version"] + "\tsecurity/lurker\t/usr/local\n"
        if action in {"install", "reinstall"}:
            require(initial_restored(before, observed), "native PKG installation conflicts with existing files")
            require(sorted(path.name for path in package.parent.iterdir()) == ["candidate.pkg"], "protected native package directory contains unplanned dependency archives")
            inspect_pkg(package, candidate["sha256"], candidate["files"], candidate["version"], candidate["abi"], candidate["altabi"],
                        candidate["system"], candidate["osreldate"], candidate["dependencies"])
            for key in ("ABI", "ALTABI"):
                actual = query(["/usr/local/sbin/pkg", "config", key])
                require(actual["exit"] == 0 and not actual["stderr"] and actual["stdout"].strip() == candidate[key.lower()], "native PKG ABI changed")
            release = query(["/sbin/sysctl", "-n", "kern.osreldate"])
            require(release["exit"] == 0 and not release["stderr"] and release["stdout"].strip() == candidate["osreldate"], "native PKG kernel cohort changed")
            for name, expected in sorted(candidate["dependencies"].items()):
                require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_+.-]*", name), "invalid native dependency name")
                actual = query(["/usr/local/sbin/pkg", "query", "%n\t%v\t%o", name])
                require(actual["exit"] == 0 and not actual["stderr"] and actual["stdout"] == name + "\t" + expected["version"] + "\t" + expected["origin"] + "\n", "native PKG dependency changed")
            argv = ["/usr/local/sbin/pkg", "add", str(package)]
        else:
            require(absent(before) or before["exit"] == 0 and not before["stderr"] and before["stdout"] == expected_registration,
                    "registered native package is not this candidate")
            if absent(before) and initial_restored(before, observed) and action == "restore":
                result = {"schema": 1, "action": action, "transaction": data["transaction"], "exit": 0, "before": before,
                          "after": before, "files": observed, "initial_restored": True, "native_log": "", "already_restored": True}
                save(terminal, result)
                return result
            require(not absent(before), "unregistered candidate files require explicit reconciliation")
            dependents = query(["/usr/local/sbin/pkg", "query", "%rn", "lurker"])
            require(dependents["exit"] in {0, 1} and not dependents["stdout"] and not dependents["stderr"],
                    "native candidate has reverse dependencies; removal would change another package")
            argv = ["/usr/local/sbin/pkg", "-o", "AUTOREMOVE=false", "delete", "-C", "-y", "-f", "lurker"]
        save(root / (action + ".native.intent.json"), {"argv": argv, "before": before})
        log = root / (action + ".native.log")
        with log.open("xb") as output:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT, env=environment, close_fds=True)
            save(root / (action + ".native.pid.json"), {"pid": process.pid})
            signature = subprocess.run(["/bin/ps", "-p", str(process.pid), "-o", "lstart="], env=environment,
                                       capture_output=True, text=True).stdout.strip() if process.poll() is None else ""
            save(root / (action + ".native.process.json"), {"pid": process.pid, "signature": signature, "argv": argv})
            # The case deadline retains this administrator and its installer.
            code = process.wait()
        after, files = registration(), observe_files(candidate["files"], layout="pkg")
        with log.open("rb") as stream:
            text = stream.read(65536).decode("utf-8", errors="replace")
        result = {"schema": 1, "action": action, "transaction": data["transaction"], "exit": code, "before": before, "after": after,
                  "files": files, "initial_restored": initial_restored(after, files), "native_log": text}
        save(terminal, result)
        return result


MUTATION_SOURCE = AUDITOR_SOURCE + "\nimport sys\n_native_children=[]\n" + "\n".join(inspect.getsource(value) for value in (
    NativeProbeTimeout, active_references, observe_files, prepare_pkg, pkg_boot_matches, mutate_pkg))
ROOT_MUTATE = MUTATION_SOURCE + '''
try:
 result=mutate_pkg(load_json(sys.stdin.buffer.read(2*1024**2)));code=0
except NativeProbeTimeout as error:
 result={"schema":1,"timed_out":True,"retained":error.activity,"uncertain":True};code=124
except Exception as error:
 result={"schema":1,"uncertain":True,"error":str(error)};code=1
print(json.dumps(result),flush=True)
raise SystemExit(code)
'''
