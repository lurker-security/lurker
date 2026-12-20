"""Keep prerequisite builds separate from the editable development clone."""

import hashlib
from pathlib import Path
import subprocess

from lurker_lab.common.recipes import checkout_scripts, prerequisite_scripts
from lurker_lab.common.records import json_bytes, sha256_file
from lurker_lab.common.source import checkout_source, private_directory


def checkout(request, source_root):
    if request["action"] != "apply":
        raise ValueError("a prerequisite source checkout requires an apply operation")
    parent = private_directory(Path(source_root) / "setup-inputs")
    destination = parent / request["source"]["commit"]
    record = checkout_source(request["bundle_path"], destination, request["source"], git_path=request["git"])
    return destination, record | {"tools_commit": request["tools_commit"]}


def script_input(source, name):
    """Use the same checkout-relative path for hashing and invocation."""
    if name.startswith("prerequisites/"):
        return str((prerequisite_scripts(source) / name.removeprefix("prerequisites/")).relative_to(source))
    return str((checkout_scripts(source) / name).relative_to(source))


def fingerprint(source, names, context):
    source = Path(source)
    for name in names:
        if Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError("invalid prerequisite recipe path")
    output = subprocess.check_output(["git", "-C", str(source), "ls-files", "-z", "--", *names])
    files = {}
    for raw in output.split(b"\0"):
        if not raw:
            continue
        name = raw.decode("utf-8")
        path = source / name
        if path.is_symlink() or not path.is_file():
            raise ValueError("prerequisite recipe input must be a tracked regular file")
        files[name] = sha256_file(path)
    if not files:
        raise ValueError("prerequisite recipe input selection is empty")
    for name in names:
        if name not in files and not any(path.startswith(name + "/") for path in files):
            raise ValueError(f"missing tracked prerequisite input: {name}")
    record = {"schema": 1, "files": files, "context": context}
    return hashlib.sha256(json_bytes(record)).hexdigest(), record


def compatible_retained_inputs(original, requested):
    """Keep original build provenance when the installed recipe still applies."""
    if not original or not requested or original["files"] != requested["files"]:
        return False
    changing_tools = {"packages", "native_cohort", "toolchains", "profile_sha256"}
    original_context = {name: value for name, value in original["context"].items() if name not in changing_tools}
    requested_context = {name: value for name, value in requested["context"].items() if name not in changing_tools}
    return original_context == requested_context
