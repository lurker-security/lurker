"""Check and restore an installed QA candidate on a verified later boot."""

from hashlib import sha256
from inspect import getsource
import re

from lurker_lab.common.records import atomic_json
from .retained_host import run


def recovery_action(mutate, packet):
    import os

    if set(packet) != {"boot", "release", "request"} or os.uname().release != packet["release"]:
        raise ValueError("The release and current assignment differ.")
    request, boot = packet["request"], packet["boot"]
    if (request["action"] not in {"probe", "restore"} or not isinstance(boot, str)
            or not boot or boot == request["lock"]["boot"]):
        raise ValueError("Use recovery only to check or restore the previous installation after a boot change.")
    return mutate(request, recovery_boot=boot)


def recovery_program(host):
    from ..macos import macos_mutation
    from ..openbsd import openbsd_mutation
    from . import deb_transaction, gentoo_mutation, pkg_mutation

    deb = deb_transaction.MUTATION_SOURCE, "mutate_transaction"
    source, function = {
        "debian": deb, "ubuntu": deb,
        "gentoo": (gentoo_mutation.MUTATION_SOURCE, "mutate_gentoo"),
        "dragonflybsd": (pkg_mutation.MUTATION_SOURCE, "mutate_pkg"),
        "openbsd": (openbsd_mutation.MUTATION_SOURCE, "mutate_openbsd"),
        "macos": (macos_mutation.MUTATION_SOURCE, "mutate_mac"),
    }[host]
    return source + "\n" + getsource(recovery_action) + f"""
import json, sys
data = sys.stdin.buffer.read(2 * 1024**2 + 1)
if len(data) > 2 * 1024**2:
    raise ValueError("The recovery request is too large.")
print(json.dumps(recovery_action({function}, json.loads(data))))
"""


def native_python(host, executable):
    from ..macos.macos_program import APPLE_FRAMEWORK

    patterns = {"debian": "/usr/bin/python3", "ubuntu": "/usr/bin/python3", "gentoo": r"/usr/bin/python3\.[0-9]+",
                "macos": re.escape(APPLE_FRAMEWORK) + r"3\.([0-9]{1,2})/bin/python3\.\1",
                "openbsd": r"/usr/local/bin/python3\.[0-9]+", "dragonflybsd": r"/usr/local/bin/python3\.[0-9]+"}
    if not re.fullmatch(patterns[host], executable):
        raise ValueError("The recorded interpreter is outside the native system directory.")
    return executable


def after_boot_action(target, python, transaction, package, action):
    identity = target.identity
    host = identity.host_id
    request = dict(schema=1, transaction=transaction, action=action, lock=target.owner)
    if host in {"debian", "ubuntu"}:
        request.update(files=package["files"], version=package["version"], architecture=package["native"]["architecture"])
    elif host != "dragonflybsd":
        request["attempt"] = sha256(f"{transaction}/abort/{identity.boot}/{action}".encode()).hexdigest()[:32]
    packet = dict(boot=identity.boot, release=identity.release, request=request)
    proof = run(target, native_python(host, python), recovery_program(host), packet, admin=True, timeout=3900)
    if (proof.get("action") != action or proof.get("transaction") != transaction or proof.get("exit", 0) != 0
            or proof.get("attempt") != request.get("attempt") or proof.get("sha256", package["sha256"]) != package["sha256"]
            or proof.get("candidate_processes", []) != []):
        raise ValueError("The package or the recovery transaction changed.")
    if action == "probe":
        if (proof["candidate_processes"] != [] or proof["files"]["admin_owned"] is not True
                or proof["files"]["bytes_match"] is not True or proof.get("stage", "installed") != "installed"):
            raise ValueError("The installed package is active or changed.")
    elif proof.get("initial_restored") is not True or proof.get("stage", "restored") != "restored":
        raise ValueError("The installation has not returned to its initial state.")
    atomic_json(target.output / ("restoration.json" if action == "restore" else "native-check.json"), proof)
    return proof
