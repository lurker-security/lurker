"""Build pinned NetBSD userland FUSE libraries without administrator access."""

import json
import lurker_lab
from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .build_inputs import fingerprint, script_input
from lurker_lab.common.checks.netbsd_fuse_probe import LIBRARIES
from .protected_install import artifact_inventory
from .sdk_steps import command


ROLE = "netbsd-fuse"
REVISION = "4299530ca04c23eff6e740a3d97d29bca16c22fe"
PATCH_SHA256 = "4a4a17aded6be53dfac0776546bb01478d55100c284136b1272dde464ff5e6c2"
BUILDER = "prerequisites/build-netbsd-fuse-prerequisite.py"
HEADERS = ["/usr/include/puffs.h", "/usr/include/fs/puffs/puffs_msgif.h", "/usr/include/sys/vnode.h", "/usr/include/sys/stat.h"]
PATCHED = {"lib/libperfuse/ops.c": "14c9420fdec410c1aa75708a7ed1da289afc71c4557b7d316edd804441dfa57d",
           "lib/libpuffs/dispatcher.c": "48258182f3afe0f02c5f95afc638bc62b4f981acb889088e7a020d35e5f890df",
           "lib/librefuse/fuse_internal.h": "ba68b2e4dc97cb666baf4b90289b2369dd259585d934d3e607d5ed6299ebfe44",
           "lib/librefuse/refuse.c": "4ed7de2a96895c9bcb26bccaa21d3a264257dee91ef84be2c61f2eda76fe04a1"}
PRIVATE_CHILD = "import json,sys; sys.path.insert(0,sys.argv.pop(1)); from lurker_lab.common.checks.netbsd_fuse_probe import native; print(json.dumps(native(sys.argv[1],administrator=False)))"


def verify_output(output, identity, inputs):
    manifest = read_json(output / "manifest.json")
    expected = {"schema": 1, "kind": "netbsd-fuse-host-prerequisite", "os": "NetBSD", "release": identity.release,
                "architecture": identity.arch, "upstream_commit": REVISION, "patch_sha256": PATCH_SHA256,
                "patched_sources": PATCHED, "features": {symbol: version for symbol, version in LIBRARIES.values()},
                "sdk_headers": inputs["context"]["sdk_headers"]}
    if any(manifest.get(name) != value for name, value in expected.items()):
        raise ValueError("NetBSD FUSE output differs from the approved native source, headers, or access policy")
    if sha256_file(output / "applied.patch") != PATCH_SHA256 or set(manifest["libraries"]) != set(LIBRARIES):
        raise ValueError("NetBSD FUSE output has an incomplete library or patch inventory")
    inventory = artifact_inventory(output)
    for name, digest in manifest["libraries"].items():
        if inventory[name]["sha256"] != digest:
            raise ValueError("NetBSD FUSE library digest mismatch")
    for name, digest in manifest["original_sources"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] != "lib":
            raise ValueError("unsafe NetBSD FUSE source inventory path")
        if inventory["source/" + name]["sha256"] != PATCHED.get(name, digest):
            raise ValueError("NetBSD FUSE retained source differs from its native build inputs")
    if not set(PATCHED).issubset(manifest["original_sources"]):
        raise ValueError("NetBSD FUSE retained source inventory omits corrected files")
    return manifest


def recipe_inputs(source, context):
    context = context | {"sdk_headers": {name: sha256_file(name) for name in HEADERS},
                         "approved_source": REVISION, "approved_patch": PATCH_SHA256}
    return fingerprint(source, [script_input(source, BUILDER), "lurker/native/netbsd/fuse-access.patch"], context)


def build(host, identity, roots, source, source_record, context, environment, lock, journal):
    if identity.system != "NetBSD":
        raise ValueError("the native FUSE library recipe requires NetBSD")
    key, inputs = recipe_inputs(source, context)
    directory = private_directory(Path(roots["cache_root"]) / "prerequisites" / ROLE / key)
    selected = directory / "selected-output.json"
    if selected.exists():
        selection = read_json(selected)
        operation = selection["operation"]
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", operation) or selection["fingerprint"] != key:
            raise ValueError("invalid retained NetBSD FUSE build identity")
        output = directory / "outputs" / operation
        if artifact_inventory(output) != selection["files"]:
            raise ValueError("retained NetBSD FUSE build digest mismatch")
        proof = read_json(output / "lab-inputs.json")
        if proof["fingerprint"] != key or proof["inputs"] != inputs:
            raise ValueError("retained NetBSD FUSE recipe identity mismatch")
    else:
        if shutil.disk_usage(directory).free < 512 * 1024**2:
            raise ValueError("provide 512 MiB free for the native NetBSD FUSE library build")
        operation = lock["operation"]
        output = private_directory(directory / "outputs") / operation
        cache = private_directory(directory / "sources")
        proof = {"schema": 1, "fingerprint": key, "inputs": inputs, "source": source_record, "operation": operation}
        atomic_json(Path(journal) / "netbsd-fuse-inputs.json", proof)
        step = command("build-netbsd-fuse", [host.tools["python"], str(Path(source) / script_input(source, BUILDER)),
                       "--cache", str(cache), "--output", str(output)], environment, journal, source=proof)
        proof = proof | {"build": step}
        verify_output(output, identity, inputs)
        atomic_json(output / "lab-inputs.json", proof)
        atomic_json(selected, {"schema": 1, "fingerprint": key, "operation": operation, "files": artifact_inventory(output)})
    verify_output(output, identity, inputs)
    # A fresh process must load all dependencies from this private build.
    env = environment.copy()
    for name in ("LD_PRELOAD", "LD_PRELOAD_32", "LD_LIBRARY_PATH_32"):
        env.pop(name, None)
    env["LD_LIBRARY_PATH"] = str(output)
    result = subprocess.run([host.tools["python"], "-c", PRIVATE_CHILD, str(Path(lurker_lab.__file__).parents[1]), str(output)],
                            env=env, capture_output=True, text=True, timeout=30)
    (Path(journal) / "verify-netbsd-fuse.log").write_text(result.stdout + result.stderr)
    atomic_json(Path(journal) / "verify-netbsd-fuse.json", {"schema": 1, "fingerprint": key, "exit": result.returncode,
                "log_sha256": sha256_file(Path(journal) / "verify-netbsd-fuse.log")})
    if result.returncode:
        raise ValueError("private NetBSD FUSE access-policy or native mapping verification failed")
    libraries = json.loads(result.stdout)
    if any(libraries[name]["sha256"] != sha256_file(output / name) for name in LIBRARIES):
        raise ValueError("private NetBSD FUSE mapped library digest mismatch")
    return output, proof
