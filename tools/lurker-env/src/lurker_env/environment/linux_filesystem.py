"""Build and install the approved external Linux protocol-5 filesystem helper."""

from pathlib import Path
import shutil

from lurker_env.common.checks.filesystem_probes import linux_marker as marker
from lurker_env.common.dependencies import DIRECTORY, checkout_dependencies
from lurker_env.common.recipes.linux_filesystem import RECIPE, ROLE, share_lkl_archives
from lurker_env.common.records import atomic_json, read_json
from lurker_env.common.source import private_directory
from .build_inputs import compatible_retained_inputs, fingerprint, script_input
from .probes import capability
from .protected_install import install, observe_installation
from .sdk_steps import command


RESERVE = 10 * 1024**3


def checkout_recipe(source):
    dependencies = checkout_dependencies(source)
    if dependencies == DIRECTORY:
        return RECIPE
    builder = script_input(source, "prerequisites/build-host-filesystem.py")
    common = "tools/common/scripts" if Path(builder).parent.name == "scripts" else Path(dependencies).parent
    return (builder, f"{common}/linux_sources.py", f"{dependencies}/{ROLE}.json", *RECIPE[3:])


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "Linux":
        raise ValueError("the Linux host filesystem recipe requires a native Linux host")
    if apply:
        recipe = checkout_recipe(source)
        key, inputs = fingerprint(source, recipe, context)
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
    scratch = None
    record = {"schema": 1, "role": ROLE, "fingerprint": key, "inputs": inputs, "installed": installed}
    if accepted:
        record.update(fingerprint=saved["fingerprint"], inputs=saved["inputs"], requested_fingerprint=key,
                      origin=saved, reused="verified-installed-prerequisite")
    if not accepted and apply:
        directory = private_directory(Path(roots["cache_root"]) / "prerequisites" / ROLE / key)
        output = directory / "output"
        available = shutil.disk_usage(roots["cache_root"]).free
        if not output.exists() and available < RESERVE:
            observed = {"free_bytes": available, "required_bytes": RESERVE, "path": roots["cache_root"]}
            return [], capability("host.linux-filesystem", {"protocol": 5}, observed, False,
                                  "Provide 10 GiB free in the host prerequisite cache."), record
        builder = Path(source) / recipe[0]
        python = host.tools["python"]
        proof = {"fingerprint": key, "inputs": inputs, "source": source_record, "operation": lock["operation"]}
        state = directory / "build.json"
        sources = directory / "sources"
        if state.exists():
            prior = read_json(state)
            if prior["fingerprint"] != key:
                raise ValueError("host filesystem build cache input identity mismatch")
            owned = prior.get("owns_sources", False)
        else:
            owned = not sources.exists()
            atomic_json(state, proof | {"status": "started", "owns_sources": owned})
        if not output.exists():
            cache = private_directory(sources)
            if owned:
                scratch = cache
            share_lkl_archives(source, cache, Path(roots["cache_root"]) / "downloads")
            step = command("build-linux-filesystem", [python, str(builder), "--offline", "--source-dir", str(cache),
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
    if accepted and scratch:
        # Keep the verified downloads and output. Failed builds retain their checkpoint.
        shutil.rmtree(scratch)
    return changes, capability("host.linux-filesystem", {"protocol": 5, "fingerprint": record["fingerprint"]}, observed, accepted,
                               "Apply setup to build and install the verified external Linux filesystem helper."), record
