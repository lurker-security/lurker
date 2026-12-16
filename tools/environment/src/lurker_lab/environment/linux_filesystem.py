"""Build and install the approved external Linux protocol-5 filesystem helper."""

import ast
from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.checks.filesystem_probes import linux_marker as marker
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .build_inputs import compatible_retained_inputs, fingerprint, script_input
from .probes import capability
from .protected_install import install, observe_installation
from .sdk_steps import command


ROLE = "linux-filesystem"
RESERVE = 10 * 1024**3


def recipe_inputs(source):
    builder = script_input(source, "prerequisites/build-host-filesystem.py")
    if not (Path(source) / builder).exists():
        builder = "lurker/native/linux/userspace/build-host-filesystem.py"
    helper = "tools/common/scripts/linux_sources.py"
    if not (Path(source) / helper).is_file():
        helper = script_input(source, "backends/build-linux-userspace.py")
    return [builder, helper, "lurker/native/linux/userspace"]


def share_lkl_archive(helper, sources, downloads):
    """Share the immutable tarball across builds, never a patched source tree."""
    # Read the selected checkout's pins without importing product code into the worker.
    pins = {node.targets[0].id: ast.literal_eval(node.value) for node in ast.parse(helper.read_bytes()).body
            if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and node.targets[0].id in {"SOURCES", "SOURCE_ARCHIVE_SHA256"}}
    if len(pins) != 2:
        return  # Older builders manage their own downloads.
    repo, revision = pins["SOURCES"]["lkl"]
    digest = pins["SOURCE_ARCHIVE_SHA256"]["lkl"]
    if repo != "lkl/linux" or not re.fullmatch("[a-f0-9]{40}", revision) or not re.fullmatch("[a-f0-9]{64}", digest):
        raise ValueError("Invalid Linux filesystem source pin")
    name = f"lkl-{revision}.tar.gz"
    shared = private_directory(downloads) / digest
    if not shared.exists() and not shared.is_symlink():
        for archive in sorted(sources.parents[1].glob("*/sources/" + name)):
            if not archive.is_symlink() and archive.is_file() and sha256_file(archive) == digest:
                shared.hardlink_to(archive)
                break
    archive = fetch_pinned({"url": f"https://codeload.github.com/{repo}/tar.gz/{revision}", "sha256": digest}, downloads)
    local = sources / name
    if not local.exists():
        local.hardlink_to(archive)


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "Linux":
        raise ValueError("the Linux host filesystem recipe requires a native Linux host")
    if apply:
        recipes = recipe_inputs(source)
        key, inputs = fingerprint(source, recipes, context)
    else:
        key = expected.get("fingerprint") if expected else None
        inputs = expected.get("inputs") if expected else None
    installed = observe_installation(ROLE, "lurker-fs")
    accepted = False
    saved = None
    if installed:
        manifest = Path(installed["manifest"])
        saved = read_json(manifest.parent / "lab-inputs.json")
        accepted = key is not None and (saved["fingerprint"] == key
                                       or (apply and compatible_retained_inputs(saved["inputs"], inputs)))
        if accepted:
            observed_marker = marker(installed["path"], environment)
            accepted = observed_marker == {"exit": 0, "marker": "lurker-userspace-5"}
    changes = []
    record = {"schema": 1, "role": ROLE, "fingerprint": key, "inputs": inputs, "installed": installed}
    if accepted:
        record.update(fingerprint=saved["fingerprint"], inputs=saved["inputs"], requested_fingerprint=key,
                      origin=saved, reused="verified-installed-prerequisite")
    if not accepted and apply:
        available = shutil.disk_usage(roots["cache_root"]).free
        if available < RESERVE:
            observed = {"free_bytes": available, "required_bytes": RESERVE, "path": roots["cache_root"]}
            return [], capability("host.linux-filesystem", {"protocol": 5}, observed, False,
                                  "Provide 10 GiB free in the host prerequisite cache."), record
        directory = private_directory(Path(roots["cache_root"]) / "prerequisites" / ROLE / key)
        cache = private_directory(directory / "sources")
        output = directory / "output"
        builder = Path(source) / recipes[0]
        python = host.tools["python"]
        proof = {"fingerprint": key, "inputs": inputs, "source": source_record, "operation": lock["operation"]}
        state = directory / "build.json"
        if state.exists() and read_json(state)["fingerprint"] != key:
            raise ValueError("host filesystem build cache input identity mismatch")
        if not state.exists():
            atomic_json(state, proof | {"status": "started"})
        if not output.exists():
            if recipes[1] == "tools/common/scripts/linux_sources.py":
                share_lkl_archive(Path(source) / recipes[1], cache, Path(roots["cache_root"]) / "downloads")
            step = command("build-linux-filesystem", [python, str(builder), "--source-dir", str(cache),
                           "--output-dir", str(output), "--jobs", str(host.build_jobs)], environment, journal, source=proof)
            atomic_json(state, proof | {"status": "ready", "build": step})
        else:
            proof = {name: value for name, value in read_json(state).items() if name in proof}
        command("verify-linux-filesystem-output", [python, str(builder), "--verify-output", str(output)],
                environment, journal, source={"fingerprint": key})
        if marker(str(output / "lurker-fs"), environment) != {"exit": 0, "marker": "lurker-userspace-5"}:
            raise ValueError("private filesystem output differs from the required protocol before administrator installation")
        input_file = output / "lab-inputs.json"
        if input_file.exists():
            if read_json(input_file)["fingerprint"] != key:
                raise ValueError("host filesystem output input identity mismatch")
        else:
            atomic_json(input_file, proof)
        step = install(ROLE, "lurker-fs", output, lock, identity, journal)
        if step["observed"]["changed"]:
            changes.append(step)
        installed = observe_installation(ROLE, "lurker-fs")
        record["installed"] = installed
        accepted = installed is not None
    observed = {"installation": installed}
    if installed and accepted:
        observed.update(marker(installed["path"], environment))
        accepted = observed["exit"] == 0 and observed["marker"] == "lurker-userspace-5"
    return changes, capability("host.linux-filesystem", {"protocol": 5, "fingerprint": record["fingerprint"]}, observed, accepted,
                               "Apply setup to build and install the verified external Linux filesystem helper."), record
