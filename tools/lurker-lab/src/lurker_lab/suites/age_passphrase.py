"""Installed age passphrase round trip with private terminal credentials."""

import hashlib
import os
from pathlib import Path
import secrets
import stat

from lurker_lab.common.records import atomic_bytes, sha256_file
from .installed import installed_candidate, private_environment


def file_observation(path):
    path = Path(path)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {"exists": False, "private": False}
    regular = stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    record = {"exists": True, "regular": regular, "uid": info.st_uid, "mode": stat.S_IMODE(info.st_mode), "bytes": info.st_size,
              "private": regular and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600}
    if regular:
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
                raise ValueError("file changed during its native observation")
            record["sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
    return record


def remove_private_files(descriptor):
    removed, retained = 0, 0
    with os.scandir(descriptor) as entries:
        names = [entry.name for entry in entries]
    for name in names:
        try:
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            if stat.S_ISDIR(info.st_mode):
                retained += 1
            else:
                os.unlink(name, dir_fd=descriptor)
                removed += 1
        except OSError:
            retained += 1
    # Report counts only. A candidate can put credential bytes in a filename.
    return {"clean": retained == 0, "removed": removed, "retained": retained}


def terminal_check(case, identifier, result):
    case.check(identifier, result["protocol_valid"] and result["status"] == "completed",
               argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"], log=result["published_log"],
               failure_reason="timeout" if result["status"] in {"timeout", "observer-timeout"} else "assertion")


def age_passphrase(case, inputs, identity, state, fixture):
    happy_only = case.recipe["parameters"].get("happy_only") is True
    if identity.system == "Darwin" and not happy_only:
        raise ValueError("the physical Mac requires a frozen happy-only age recipe")
    if identity.system not in {"Linux", "FreeBSD", "DragonFly", "NetBSD", "OpenBSD", "Darwin"}:
        raise ValueError("this age adapter requires an admitted Unix package installation")
    binary = installed_candidate(case, state)
    expected = case.recipe["parameters"]["input"]
    fixture = Path(fixture)
    if not fixture.is_file():
        case.block("setup", {"capability": "pinned-bitcoin-pdf", "available": False})
    observed = file_observation(fixture)
    case.add_evidence("pinned-input", observed)
    valid = observed.get("regular") is True and observed.get("bytes") == expected["bytes"] and observed.get("sha256") == expected["sha256"]
    case.check("pinned-input-match", valid)
    environment = private_environment(case, inputs)
    payload = case.work / "payload"
    payload.mkdir(mode=0o700)
    payload_fd = os.open(payload, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    temporary_fd = os.open(environment["TMPDIR"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    home_fd = os.open(environment["HOME"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    source, cipher, restored, wrong = (payload / name for name in ("input.pdf", "encrypted.age", "restored.pdf", "wrong.pdf"))
    cleanup = {"clean": False}
    case.cleanup = "unknown"
    try:
        data = fixture.read_bytes()
        if len(data) != expected["bytes"] or hashlib.sha256(data).hexdigest() != expected["sha256"]:
            raise ValueError("pinned input changed before private staging")
        atomic_bytes(source, data)
        credential = secrets.token_urlsafe(32).encode("ascii")
        result = case.terminal_operation("age-encrypt", [binary, "encrypt", "--type", "age", "--passphrase", str(source), str(cipher)],
                                         case.work, environment, inputs, ["Passphrase: ", "Confirm passphrase: "], [credential, credential])
        terminal_check(case, "encrypt-terminal-protocol", result)
        case.check("encrypt-exit", result["exit"])
        encrypted = file_observation(cipher)
        case.add_evidence("encrypted-file", encrypted)
        case.check("cipher-private", encrypted["private"])
        case.check("ciphertext-nonempty-and-distinct", encrypted.get("bytes", 0) > 0 and encrypted.get("sha256") != expected["sha256"])
        result = case.terminal_operation("age-decrypt", [binary, "decrypt", "--type", "age", "--passphrase", str(cipher), str(restored)],
                                         case.work, environment, inputs, ["Passphrase: "], [credential])
        terminal_check(case, "correct-decrypt-terminal-protocol", result)
        case.check("correct-decrypt-exit", result["exit"])
        decrypted = file_observation(restored)
        case.add_evidence("restored-file", decrypted)
        matching = decrypted.get("regular") is True and decrypted.get("bytes") == len(data) and decrypted.get("sha256") == expected["sha256"]
        case.check("restored-byte-match", matching and restored.read_bytes() == data)
        case.check("restored-private", decrypted["private"])
        if not happy_only:
            wrong_credential = secrets.token_urlsafe(32).encode("ascii")
            if wrong_credential == credential:
                raise ValueError("private case credentials unexpectedly match")
            result = case.terminal_operation("age-wrong-decrypt", [binary, "decrypt", "--type", "age", "--passphrase", str(cipher), str(wrong)],
                                             case.work, environment, inputs, ["Passphrase: "], [wrong_credential])
            terminal_check(case, "wrong-decrypt-terminal-protocol", result)
            case.check("wrong-decrypt-completed", result["status"] == "completed")
            case.check("wrong-decrypt-exit", result["exit"])
            case.check("wrong-diagnostic", case.recipe["parameters"]["wrong_diagnostic"] in Path(result["log"]).read_text())
            case.check("wrong-output-absent", not os.path.lexists(wrong))
            staging = sum(len(list(directory.glob(".lurker-file-*"))) for directory in (payload, Path(environment["TMPDIR"]), Path(environment["HOME"])))
            case.add_evidence("wrong-private-staging", {"count": staging})
            case.check("wrong-private-staging-absent", staging == 0)
        case.check("source-unchanged", file_observation(source).get("sha256") == expected["sha256"] and sha256_file(fixture) == expected["sha256"])
    finally:
        if not case.retained:
            payload_cleanup, temporary_cleanup, home_cleanup = (remove_private_files(descriptor) for descriptor in (payload_fd, temporary_fd, home_fd))
            cleanup = {"clean": all(item["clean"] for item in (payload_cleanup, temporary_cleanup, home_cleanup)),
                       "payload": payload_cleanup, "temporary": temporary_cleanup, "home": home_cleanup}
        else:
            cleanup = {"clean": False, "reason": "retained process ownership requires reconciliation"}
        os.close(payload_fd)
        os.close(temporary_fd)
        os.close(home_fd)
        case.add_evidence("private-file-cleanup", cleanup)
        case.cleanup = "clean" if cleanup["clean"] else "unknown"
    case.check("cleanup-complete", cleanup["clean"])
