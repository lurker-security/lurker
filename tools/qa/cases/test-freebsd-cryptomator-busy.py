#!/usr/bin/env python3
"""Keep a native FreeBSD Cryptomator mount busy, then verify managed close."""

import argparse
import ctypes
import hashlib
import json
import os
import platform
import pwd
import runpy
import secrets
import stat
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path

suite = runpy.run_path(str(Path(__file__).with_name("test-filesystem-cli.py")))
terminal = suite["terminal"]
write = suite["atomic_json"]
BINARY = "/usr/local/bin/lurker"


def process_observation(pid):
    result = subprocess.run(
        ["/bin/ps", "-p", str(pid), "-o", "lstart=", "-o", "comm="],
        check=False,
        capture_output=True,
        timeout=10,
        text=True,
        env={"LC_ALL": "C", "TZ": "UTC"},
    )
    if result.returncode == 1 and not result.stdout.strip() and not result.stderr:
        return None
    if result.returncode != 0 or result.stderr or len(result.stdout.splitlines()) != 1:
        raise RuntimeError("The installed backend process identity is uncertain")
    return result.stdout.strip()


def managed_session(source, mountpoint):
    runtime = Path(pwd.getpwuid(os.geteuid()).pw_dir).resolve(strict=True) / ".lurker/run/folders"
    info = runtime.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o077
    ):
        raise RuntimeError("The product session directory is not private")
    matches = []
    for entry in runtime.iterdir():
        path = entry / "session.json"
        if entry.is_symlink() or not path.is_file() or path.is_symlink():
            continue
        with path.open("rb") as record:
            data = record.read(65537)
        if len(data) > 65536:
            raise RuntimeError("The product session record exceeds its bound")
        value = json.loads(data)
        if value["source"] == str(source) and value["mountpoint"] == str(mountpoint):
            matches.append((entry, value))
    if len(matches) != 1:
        raise RuntimeError("The product did not identify one original managed session")
    directory, match = matches[0]
    if (
        match["backend"] != "cryptomator"
        or match.get("managed", {}).get("protocol") != 1
    ):
        raise RuntimeError(
            "The private Cryptomator backend requires managed protocol 1"
        )
    return directory, {
        name: match[name]
        for name in ("process", "supervisor", "mount_identity", "managed_underlay")
    }


def compile_probe(work):
    source = Path(__file__).with_name("mount-probe.c")
    library = work / "mount-probe.so"
    command = [
        "/usr/bin/cc",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-shared",
        "-fPIC",
        source,
        "-o",
        library,
    ]
    subprocess.run(command, check=True, capture_output=True, timeout=60)
    function = ctypes.CDLL(str(library)).lurker_lab_mount_probe
    function.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    function.restype = ctypes.c_int
    return function


def mounted_descriptor(probe, file, target, session):
    output = ctypes.create_string_buffer(65536)
    if probe(file.fileno(), output, len(output)) != 0:
        raise RuntimeError("The native mount identity could not be observed")
    observed = json.loads(output.value)
    identity = session["mount_identity"]
    if not identity.startswith("freebsd-fsid:"):
        raise RuntimeError("The saved mount identity is not a native FreeBSD FSID")
    expected = json.loads(identity.removeprefix("freebsd-fsid:"))
    if (
        observed["mountpoint"] != str(target)
        or observed["readonly"] is not False
        or not int(observed["held_fsid"], 16)
        or observed["held_fsid"] != observed["table_fsid"]
        or observed["held_fsid"] != bytes(expected["fsid"]).hex()
        or observed["filesystem"] != expected["filesystem"]
        or observed["source"] != expected["source"]
    ):
        raise RuntimeError(
            "The native mount identity differs from the original managed mount"
        )
    return observed


def resources_released(directory, session, target, original):
    after = target.lstat()
    return (
        not os.path.ismount(target)
        and not os.path.lexists(directory)
        and (after.st_dev, after.st_ino) == (original.st_dev, original.st_ino)
        and process_observation(session["process"]["pid"]) is None
        and process_observation(session["supervisor"]["pid"]) is None
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pdf", required=True, type=Path)
    args = parser.parse_args()
    if platform.system() != "FreeBSD" or os.geteuid() == 0:
        parser.error("Run the installed case as the assigned FreeBSD login")
    work = Path(
        tempfile.mkdtemp(prefix="cryptomator-busy-", dir=args.root.resolve(strict=True))
    )
    source, target = work / "encrypted", work / "mounted"
    target.mkdir(mode=0o700)
    original = target.lstat()
    password = "Lurker9!" + secrets.token_urlsafe(24)
    result = {"case": "F05", "commit": args.commit, "status": "failed", "steps": {}}
    pdf = args.pdf.read_bytes()
    expected = hashlib.sha256(pdf).hexdigest()
    result["input_sha256"] = expected
    directory = session = None

    def cli(label, action, *operands, credential=None, success=True):
        argv = [
            BINARY,
            action,
            "--method",
            "cryptomator",
            "--color=never",
            *map(str, operands),
        ]
        log = work / (label + ".log")
        data = terminal(argv, credential, 120, log)
        result["steps"][label] = data
        if data["timed_out"] or (data["exit_code"] == 0) != success:
            raise RuntimeError(
                f"The installed CLI returned an unexpected {label} result"
            )
        return log.read_text(errors="replace")

    try:
        probe = compile_probe(work)
        cli("create", "create", source, credential=password)
        cli("mount", "mount", source, target, credential=password)
        directory, session = managed_session(source, target)
        result["managed_session"] = session
        jvm = session["process"]["pid"]
        supervisor = session["supervisor"]["pid"]
        birth = process_observation(jvm)
        supervisor_birth = process_observation(supervisor)
        if not birth or "java" not in birth or supervisor == jvm or not supervisor_birth:
            raise RuntimeError("The original managed JVM and supervisor are not running")
        mount_file = target / "bitcoin.pdf"
        with mount_file.open("xb") as stream:
            stream.write(pdf)
            stream.flush()
            os.fsync(stream.fileno())
        with mount_file.open("rb") as holder:
            before = mounted_descriptor(probe, holder, target, session)
            output = cli("busy-close", "unmount", target, success=False)
            if "Managed close was not confirmed" not in output:
                raise RuntimeError(
                    "The busy close did not report the retained managed session"
                )
            if (
                managed_session(source, target) != (directory, session)
                or process_observation(jvm) != birth
                or process_observation(supervisor) != supervisor_birth
            ):
                raise RuntimeError("The busy close replaced the managed session or a process")
            digest = hashlib.file_digest(holder, "sha256").hexdigest()
            if (
                mounted_descriptor(probe, holder, target, session) != before
                or digest != expected
            ):
                raise RuntimeError(
                    "The busy close changed the original native mount or payload"
                )
            result["busy_native_mount"] = before
            result["busy_jvm_retained"] = True
            result["busy_supervisor_retained"] = True
            result["busy_payload_sha256"] = digest
        output = cli("normal-close", "unmount", target)
        if (
            "Directory vault closed." not in output
            or not resources_released(directory, session, target, original)
        ):
            raise RuntimeError(
                "The original managed close did not restore the underlay and release both processes"
            )
        result["managed_close_confirmed"] = True
        result["status"] = "passed"
    except (
        OSError,
        RuntimeError,
        ValueError,
        KeyError,
        subprocess.SubprocessError,
    ) as error:
        result["error"] = str(error)
    finally:
        if os.path.ismount(target):
            with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                cli("cleanup-close", "unmount", target)
        result["mount_remaining"] = os.path.ismount(target)
        result["resources_released"] = False
        if session is not None:
            with suppress(OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError):
                result["resources_released"] = resources_released(directory, session, target, original)
        receipt = work / "result.json"
        write(receipt, result)
    print(json.dumps({"status": result["status"], "receipt": str(receipt)}), flush=True)
    return int(result["status"] != "passed" or not result["resources_released"])


if __name__ == "__main__":
    raise SystemExit(main())
