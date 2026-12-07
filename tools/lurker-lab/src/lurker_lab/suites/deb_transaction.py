"""Fixed administrator-side preparation for a native DEB transaction."""

import inspect


def prepare_transaction(data):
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

    active = trusted("/var/db/lurker-lab/active", True)
    owner_path, token_path = trusted(active / "owner.json"), trusted(active / "token")
    owner = json.loads(owner_path.read_bytes())
    require(owner == data["lock"] and token_path.read_text().strip() == owner["token"], "package operation does not own the machine lock")
    require(type(owner["uid"]) is int and owner["uid"] > 0, "invalid package login identity")
    machine = "machine-id:" + Path("/etc/machine-id").read_text().strip()
    require(owner["machine"] == hashlib.sha256(machine.encode()).hexdigest()
            and owner["boot"] == Path("/proc/sys/kernel/random/boot_id").read_text().strip(), "machine lock is stale")
    directory("/var/db/lurker-lab/package-transactions", 0o700)
    root = directory("/var/db/lurker-lab/package-transactions/" + data["transaction"], 0o700)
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
        public = ["/usr/bin/lurker", "/usr/bin/lurker-desktop", "/usr/share/applications/io.lurker.desktop.desktop", "/usr/share/pixmaps/lurker.png"]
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


ROOT_PREPARE = "import json,sys\n" + inspect.getsource(prepare_transaction) + "\nprint(json.dumps(prepare_transaction(json.loads(sys.stdin.buffer.read(2*1024**2)))))\n"
