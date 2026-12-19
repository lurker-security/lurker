"""Build and install the approved external Linux protocol-5 filesystem helper."""

from pathlib import Path
import re
import shutil

from lurker_lab.common.checks.filesystem_probes import linux_marker as marker
from lurker_lab.common.dependencies import DIRECTORY, inputs
from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .build_inputs import compatible_retained_inputs, fingerprint
from .probes import capability
from .protected_install import install, observe_installation
from .sdk_steps import command


ROLE = "linux-filesystem"
RESERVE = 10 * 1024**3
BUILDER = "tools/environment/scripts/build-host-filesystem.py"
RECIPE = (BUILDER, "tools/common/scripts/linux_sources.py", f"{DIRECTORY}/{ROLE}.json",
          "lurker/native/linux/userspace/patches/lkl.patch", "lurker/native/linux/userspace/patches/host-io-error.patch")


def share_lkl_archives(source, sources, downloads):
    """Keep one verified archive and stable update for Setup and Build."""
    release = inputs(ROLE, source)
    lkl, stable = release["lkl"], release["stable_patch"]
    repo, revision = lkl["repository"], lkl["revision"]
    if (repo != "lkl/linux" or not re.fullmatch("[a-f0-9]{40}", revision)
            or not re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", stable["version"])):
        raise ValueError("Invalid Linux filesystem source")
    records = {f"lkl-{revision}.tar.gz": lkl | {"url": f"https://codeload.github.com/{repo}/tar.gz/{revision}"},
               f"patch-{stable['version']}.xz": stable}
    for name, record in records.items():
        archive = fetch_pinned(record, downloads)
        local = sources / name
        if local.is_symlink() or (local.exists() and sha256_file(local) != record["sha256"]):
            raise ValueError(f"Cached Linux filesystem input differs: {name}")
        if not local.exists():
            local.hardlink_to(archive)


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "Linux":
        raise ValueError("the Linux host filesystem recipe requires a native Linux host")
    if apply:
        key, inputs = fingerprint(source, RECIPE, context)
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
        builder = Path(source) / BUILDER
        python = host.tools["python"]
        proof = {"fingerprint": key, "inputs": inputs, "source": source_record, "operation": lock["operation"]}
        state = directory / "build.json"
        if state.exists() and read_json(state)["fingerprint"] != key:
            raise ValueError("host filesystem build cache input identity mismatch")
        if not state.exists():
            atomic_json(state, proof | {"status": "started"})
        if not output.exists():
            share_lkl_archives(source, cache, Path(roots["cache_root"]) / "downloads")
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
