"""Fixed administrator-side preparation for a native DEB transaction."""

import inspect

from lurker_lab.common.formats.linux_payload import PUBLIC
from .installed_files import observe_files
from lurker_lab.suites.linux.linux_guard import confirmed_linux_handoff, root_path


def prepare_transaction(data, *, read_prepared_after_reboot=False, recovery_boot=None):
    # This function runs under the OS Python with -I -S; it imports no candidate code.
    import fcntl
    import hashlib
    import json
    import os
    from pathlib import Path
    import re
    import shutil
    import stat
    import subprocess
    import tempfile

    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(os.geteuid() == 0, "package preparation requires the administrator")
    require(set(data) == {"schema", "action", "transaction", "lock", "package", "sha256", "bytes"}
            and type(data["schema"]) is int and data["schema"] == 1 and data["action"] == "prepare",
            "invalid package preparation request")
    require(isinstance(data["transaction"], str) and re.fullmatch(r"[a-f0-9]{32}", data["transaction"]), "invalid transaction identity")
    require(isinstance(data["sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", data["sha256"]), "invalid package digest")
    require(type(data["bytes"]) is int and 0 < data["bytes"] <= 8 * 1024**3, "invalid package length")

    def trusted(path, directory=False):
        path = Path(path)
        for item in [path, *path.parents]:
            info = item.lstat()
            require(info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode),
                    "unsafe administrator path: " + str(item))
        require(path.is_dir() if directory else path.is_file(), "administrator path has the wrong type")
        return path

    def directory(path, mode):
        path = Path(path)
        if not path.exists():
            directory(path.parent, 0o755)
            path.mkdir(mode=mode)
            path.chmod(mode)
        return trusted(path, True)

    def save(path, value):
        encoded = (json.dumps(value, sort_keys=True) + "\n").encode()
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        descriptor = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    active = trusted("/var/db/lurker/lab/active", True)
    owner_path, token_path = trusted(active / "owner.json"), trusted(active / "token")
    owner = json.loads(owner_path.read_bytes())
    require(owner == data["lock"] and token_path.read_text().strip() == owner["token"], "package operation does not own the machine lock")
    require(type(owner["uid"]) is int and owner["uid"] > 0, "invalid package login identity")
    machine = "machine-id:" + Path("/etc/machine-id").read_text().strip()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    require(owner["machine"] == hashlib.sha256(machine.encode()).hexdigest(), "machine lock is stale")
    changed = boot != owner["boot"]
    journal = Path("/var/db/lurker/lab/package-transactions") / data["transaction"]
    if changed:
        require(read_prepared_after_reboot and (boot == recovery_boot or confirmed_linux_handoff(active, owner, boot)), "machine lock is stale")
        root = trusted(journal, True)
        trusted(root / "prepared.json")
        trusted(root / "claim.json")
        trusted(root / "guard")
    else:
        root = directory(journal, 0o700)
    # The process holds this advisory lock until its terminal publication is durable.
    with (root / "guard").open("a+b") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        claim = root / "claim.json"
        if claim.exists():
            trusted(claim)
            require(json.loads(claim.read_bytes()) == data, "package preparation input changed")
        else:
            save(claim, data)
        terminal = root / "prepared.json"
        if terminal.exists():
            trusted(terminal)
            return json.loads(terminal.read_bytes())
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC"}
        # This probe cannot install, remove, configure or upgrade a package.
        query = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\t${Architecture}\n", "lurker"],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, env=environment, timeout=30)
        audit = subprocess.run(["/usr/bin/dpkg", "--audit"], stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, env=environment, timeout=30)
        public = ["/" + name for name in sorted(PUBLIC)]
        conflicts = [name for name in ["/usr/lib/lurker", *public] if os.path.lexists(name)]
        absent = query.returncode == 1 and not query.stdout
        initial = {"package_absent": absent, "query_exit": query.returncode, "query": query.stdout,
                   "audit_exit": audit.returncode, "audit": audit.stdout, "conflicts": conflicts}
        if not absent or conflicts or audit.returncode != 0 or audit.stdout.strip() or audit.stderr.strip():
            result = {"schema": 1, "ready": False, "transaction": data["transaction"], "initial": initial,
                      "reason": "initial installation requires a verified export or conflicting paths require restoration data"}
            save(terminal, result)
            return result
        parent = directory("/usr/local/share/lurker-lab/package-candidates", 0o755)
        destination = parent / data["sha256"]
        if not destination.exists():
            source = Path(data["package"])
            require(source.is_absolute(), "candidate source must be absolute")
            stage = Path(tempfile.mkdtemp(prefix=".candidate-", dir=parent))
            try:
                with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW), "rb") as incoming:
                    info = os.fstat(incoming.fileno())
                    require(stat.S_ISREG(info.st_mode) and info.st_uid == owner["uid"] and info.st_nlink == 1
                            and info.st_size == data["bytes"], "candidate source identity or length changed")
                    with (stage / "candidate.deb").open("xb") as outgoing:
                        shutil.copyfileobj(incoming, outgoing)
                        outgoing.flush()
                        os.fsync(outgoing.fileno())
                with (stage / "candidate.deb").open("rb") as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest() == data["sha256"], "candidate bytes changed before protected staging")
                (stage / "candidate.deb").chmod(0o444)
                stage.chmod(0o755)
                os.rename(stage, destination)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
        candidate = trusted(destination / "candidate.deb")
        require(candidate.stat().st_nlink == 1 and candidate.stat().st_size == data["bytes"], "protected candidate identity changed")
        with candidate.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == data["sha256"], "protected candidate digest changed")
        result = {"schema": 1, "ready": True, "transaction": data["transaction"], "initial": initial,
                  "candidate": str(candidate), "sha256": data["sha256"], "bytes": data["bytes"]}
        save(terminal, result)
        return result


PREPARE_CODE = "PUBLIC = " + repr(sorted(PUBLIC)) + "\n" + "\n".join(inspect.getsource(function) for function in
                         (root_path, confirmed_linux_handoff, prepare_transaction))
ROOT_PREPARE = "import json,sys\n" + PREPARE_CODE + "\nprint(json.dumps(prepare_transaction(json.loads(sys.stdin.buffer.read(2*1024**2)))))\n"


def mutate_transaction(data, *, recovery_boot=None):
    import fcntl
    import hashlib
    import json
    import os
    from pathlib import Path
    import re
    import stat
    import subprocess
    import tarfile
    import tempfile

    def require(condition, message):
        if not condition:
            raise ValueError(message)

    require(os.geteuid() == 0, "package mutation requires the administrator")
    require(set(data) == {"schema", "action", "transaction", "lock", "files", "version", "architecture"}
            and type(data["schema"]) is int and data["schema"] == 1, "invalid package mutation request")
    require(data["action"] in {"install", "remove", "reinstall", "restore", "probe"}, "invalid native package action")
    require(isinstance(data["transaction"], str) and re.fullmatch(r"[a-f0-9]{32}", data["transaction"]), "invalid transaction identity")
    require(isinstance(data["version"], str) and re.fullmatch(r"[0-9][0-9A-Za-z.+~\-]*", data["version"]), "invalid candidate version")
    require(data["architecture"] in {"amd64", "arm64"}, "invalid DEB architecture")
    root = Path("/var/db/lurker/lab/package-transactions") / data["transaction"]
    for item in [root / "claim.json", root, *root.parents]:
        info = item.lstat()
        require(info.st_uid == 0 and not info.st_mode & 0o022 and not stat.S_ISLNK(info.st_mode), "unsafe transaction journal")
    claim = json.loads((root / "claim.json").read_bytes())
    require(claim["lock"] == data["lock"], "package mutation has a different machine lock")
    prepared = prepare_transaction(claim, read_prepared_after_reboot=data["action"] != "install",
                                   recovery_boot=recovery_boot if data["action"] in {"probe", "restore"} else None)
    require(prepared["ready"] is True, "initial installation is not restorable")
    candidate = Path(prepared["candidate"])

    def save(path, value):
        with tempfile.NamedTemporaryFile(dir=root, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write((json.dumps(value, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        temporary.chmod(0o600)
        os.replace(temporary, path)
        descriptor = os.open(root, os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def query():
        result = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}\t${Architecture}\n", "lurker"],
                                stdin=subprocess.DEVNULL, capture_output=True, text=True, env=environment, timeout=30)
        return {"exit": result.returncode, "stdout": result.stdout, "stderr": result.stderr}

    def inactive():
        active, observed = [], 0
        for entry in Path("/proc").glob("[0-9]*/exe"):
            try:
                executable = str(entry.readlink()).removesuffix(" (deleted)")
                maps = (entry.parent / "maps").read_text()
            except (FileNotFoundError, ProcessLookupError):
                continue
            observed += 1
            if executable.startswith("/usr/lib/lurker/") or Path(executable).name in {"lurker", "lurker-helper", "lurker-desktop"} or "/usr/lib/lurker/" in maps:
                active.append(int(entry.parent.name))
        require(observed > 0 and not active, "candidate processes or mappings remain active: " + str(active))

    environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "LANG": "C", "TZ": "UTC", "DEBIAN_FRONTEND": "noninteractive"}
    with (root / "guard").open("a+b") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require(json.loads(Path("/var/db/lurker/lab/active/owner.json").read_bytes()) == data["lock"], "machine lock changed")
        binding = {name: data[name] for name in ("schema", "transaction", "lock", "files", "version", "architecture")}
        identity_path = root / "candidate.json"
        if identity_path.exists():
            require(json.loads(identity_path.read_bytes()) == binding, "candidate installation identity changed")
        else:
            require(data["action"] == "install", "transaction has no admitted installation")
            save(identity_path, binding)
        if data["action"] == "probe":
            inactive()
            return {"schema": 1, "action": "probe", "transaction": data["transaction"],
                    "candidate_processes": [], "files": observe_files(data["files"]), "registration": query()}
        terminal = root / (data["action"] + ".result.json")
        if terminal.exists():
            return json.loads(terminal.read_bytes())
        intent = root / (data["action"] + ".intent.json")
        require(not intent.exists(), "native package action has uncertain ownership; reconcile its original process")
        prerequisites = {"install": None, "remove": "install", "reinstall": "remove", "restore": None}
        previous = prerequisites[data["action"]]
        if previous:
            previous_path = root / (previous + ".result.json")
            require(previous_path.exists() and json.loads(previous_path.read_bytes())["exit"] == 0, "native package action is out of order")
        require(not (root / "restore.result.json").exists(), "transaction already restored its initial state")
        with candidate.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == prepared["sha256"], "protected package bytes changed")
        inactive()
        observed = observe_files(data["files"])
        before = query()
        absent = before["exit"] == 1 and not before["stdout"]
        if data["action"] in {"install", "reinstall"}:
            require(absent and observed["admin_owned"] and len(observed["missing"]) == observed["expected_files"] and not os.path.lexists("/usr/lib/lurker"), "candidate installation conflicts with existing files")
            # Only the fixed runtime directory setup is accepted by the package audit.
            control_tar = root / (data["action"] + ".control.tar")
            with control_tar.open("xb") as output:
                subprocess.run(["/usr/bin/dpkg-deb", "--ctrl-tarfile", str(candidate)], stdin=subprocess.DEVNULL,
                               stdout=output, stderr=subprocess.PIPE, env=environment, check=True, timeout=30)
            require(control_tar.stat().st_size <= 2 * 1024**2, "candidate controls exceed their bound")
            with tarfile.open(control_tar, "r:") as archive:
                members = [item for item in archive if item.name not in {".", "./"}]
                for script in list(members):
                    if script.name in {"postinst", "./postinst"}:
                        expected = b"#!/bin/sh\nset -e\n/usr/bin/install -d -m 1777 /run/lurker-run /run/lurker-session\n"
                        require(len(members) == 2 and script.isfile() and script.mode == 0o755
                                and archive.extractfile(script).read() == expected, "unexpected runtime setup")
                        members.remove(script)
                require(len(members) == 1 and members[0].name in {"control", "./control"} and members[0].isfile(), "candidate has executable or unexpected package controls")
            metadata = subprocess.run(["/usr/bin/dpkg-deb", "-f", str(candidate), "Package", "Version", "Architecture"],
                                      stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True, env=environment, timeout=30)
            expected = "Package: lurker\nVersion: " + data["version"] + "\nArchitecture: " + data["architecture"] + "\n"
            require(metadata.stdout == expected, "protected package identity differs from the admitted candidate")
            argv = ["/usr/bin/dpkg", "--install", str(candidate)]
        else:
            require(absent or (before["exit"] == 0 and before["stdout"].endswith("\t" + data["version"] + "\t" + data["architecture"] + "\n")), "registered package is not this candidate")
            require(not observed["changed"] and not observed["unexpected"], "candidate files changed before removal")
            argv = ["/usr/bin/dpkg", "--purge" if data["action"] == "restore" else "--remove", "lurker"]
        save(intent, {"schema": 1, "action": data["action"], "argv": argv, "before": before, "worker_pid": os.getpid()})
        # The caller applies the deadline. A timed-out caller retains this process;
        # neither this process nor its native installer is killed or relaunched.
        with (root / (data["action"] + ".native.log")).open("xb") as output:
            process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                       env=environment, close_fds=True)
            signature = subprocess.run(["/usr/bin/ps", "-p", str(process.pid), "-o", "lstart="],
                                       capture_output=True, text=True, env=environment, timeout=30).stdout.strip()
            save(root / (data["action"] + ".process.json"), {"pid": process.pid, "signature": signature})
            code = process.wait()
        after = query()
        files = observe_files(data["files"])
        restored = after["exit"] == 1 and not after["stdout"] and files["admin_owned"] and len(files["missing"]) == files["expected_files"] and not os.path.lexists("/usr/lib/lurker")
        result = {"schema": 1, "action": data["action"], "transaction": data["transaction"], "exit": code,
                  "before": before, "after": after, "files": files, "initial_restored": restored,
                  "native_log": (root / (data["action"] + ".native.log")).read_bytes()[:65536].decode("utf-8", errors="replace")}
        save(terminal, result)
        return result


MUTATION_SOURCE = ("import json,sys\n" + inspect.getsource(observe_files) + "\n" + PREPARE_CODE
               + "\n" + inspect.getsource(mutate_transaction))
ROOT_MUTATE = MUTATION_SOURCE + "\nprint(json.dumps(mutate_transaction(json.loads(sys.stdin.buffer.read(2*1024**2)))))\n"
