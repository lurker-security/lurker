"""Bind native library recovery to the original setup request and live identity."""

from pathlib import Path
import re
import subprocess

from lurker_lab.common.inventory import Host
from lurker_lab.common.records import read_json, sha256_file
from lurker_lab.common.transport.ssh import IDENTITY_PROBE, parse_identity
from .netbsd_library_install import execute


def reconcile(root, request_sha256, token):
    root = Path(root)
    if not re.fullmatch(r"[a-f0-9]{64}", request_sha256):
        raise ValueError("native library recovery requires the frozen setup request digest")
    path = root.parent.parent / (request_sha256 + ".json")
    if path.is_symlink() or sha256_file(path) != request_sha256:
        raise ValueError("native library recovery request digest mismatch")
    request = read_json(path)
    step = read_json(root / "install-netbsd-fuse.json")
    if (request["schema"] != 1 or request["action"] != "apply" or request["token"] != token
            or request["operation"] != root.name or step["request"]["action"] != "install"):
        raise ValueError("native library recovery differs from its original setup operation")
    host = Host(**request["host"])
    identity = parse_identity(host, subprocess.check_output(["/bin/sh", "-c", IDENTITY_PROBE]))
    if identity.system != "NetBSD" or identity.record() != request["identity"]:
        raise ValueError("native library recovery host identity changed")
    owner = {"schema": 1, "token": token, "operation": root.name, "machine": identity.machine,
             "boot": identity.boot, "uid": identity.uid, "host_id": identity.host_id}
    if step["request"]["lock"] != owner:
        raise ValueError("native library recovery lock differs from the original installation")
    return execute(identity, owner, root, recover=True)["observed"]
