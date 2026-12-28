"""Build the native FreeBSD guardian from the selected checkout's release inputs."""

import os
import re
import shutil
from pathlib import Path
from urllib.error import URLError

from lurker_env.common.checks.filesystem_probes import GUARDIAN_PROTOCOL
from lurker_env.common.checks.filesystem_probes import guardian_marker as marker
from lurker_env.common.dependencies import checkout_dependencies
from lurker_env.common.dependencies import inputs as dependency_inputs
from lurker_env.common.downloads import fetch_pinned
from lurker_env.common.layout import setup_directory
from lurker_env.common.records import atomic_json, read_json, sha256_file
from lurker_env.common.source import private_directory
from lurker_env.common.transport.jobs import live_identity

from .build_inputs import compatible_retained_inputs, fingerprint, script_input
from .probes import capability
from .protected_install import artifact_inventory, install, observe_installation
from .sdk_steps import command

ROLE = "freebsd-guardian"
RESERVE = 10 * 1024**3
GUARDIAN_INPUTS = ("native/shared/lkl/guardian-protocol.h", "native/shared/lkl/guardian-runtime.h",
                   "native/freebsd/lkl/guardian-platform.h", "native/freebsd/lkl/guardian-service.h",
                   "native/freebsd/lkl/guardian-native.h", "native/freebsd/lkl/guardian-worker.h",
                   "native/freebsd/lkl/guardian-launch.h")
BUILDER = "prerequisites/build-freebsd-lkl.py"


def checkout_recipe(source):
    return [script_input(source, BUILDER), f"{checkout_dependencies(source)}/{ROLE}.json",
            "lurker/native/freebsd/lkl/host-io.patch", "lurker/native/freebsd/lkl/guardian-io.patch",
            *("lurker/" + name for name in GUARDIAN_INPUTS)]


def release_inputs(source=None):
    return dependency_inputs(ROLE, source) | {"protocol": "freebsd-lkl-host-io-1", "guardian_protocol": GUARDIAN_PROTOCOL}


def stage_archive(cache, work, release):
    """Reuse the FreeBSD port's distfile when GitHub throttles large archives."""
    revision = release["source_revision"]
    archive = {"sha256": release["source_sha256"], "bytes": release["source_bytes"]}
    distfile = release["port_distfile"].format(revision=revision)
    try:
        path = fetch_pinned(archive | {"url": "https://pkg.freebsd.org/ports-distfiles/" + distfile}, cache)
    except (URLError, TimeoutError):
        path = fetch_pinned(archive | {"url": f"https://codeload.github.com/lkl/linux/tar.gz/{revision}"}, cache)
    os.link(path, private_directory(work / "downloads") / "linux.tar.gz")


def verify_output(output, proof, environment):
    manifest = read_json(output / "host-tool.json")
    release = proof["inputs"]["context"][ROLE]
    if any(manifest.get(name) != value for name, value in release.items()):
        raise ValueError("FreeBSD guardian output differs from its approved source and protocols")
    if set(manifest["guardian_inputs"]) != set(GUARDIAN_INPUTS):
        raise ValueError("FreeBSD guardian output has an incomplete header input set")
    for name, digest in manifest["guardian_inputs"].items():
        if not digest or proof["inputs"]["files"].get("lurker/" + name) != digest:
            raise ValueError("FreeBSD guardian header input differs from the verified recipe")
    sources = {"sources/linux.tar.gz": release["source_sha256"]}
    sources.update(("sources/" + name, digest) for name, digest in release["port_patches"])
    for path, digest in proof["inputs"]["files"].items():
        name = path.removeprefix("lurker/") if path.startswith("lurker/") else Path(path).name
        sources["sources/" + name] = digest
    actual = {"sources/" + name: record["sha256"] for name, record in artifact_inventory(output / "sources").items()}
    if (manifest.get("sources") != sources or actual != sources
            or sha256_file(output / "COPYING") != manifest["copying_sha256"]):
        raise ValueError("FreeBSD guardian release sources or license differ from the verified build")
    if sha256_file(output / "lklfuse") != manifest["binary_sha256"] or not marker(output / "lklfuse", environment):
        raise ValueError("FreeBSD guardian binary or protocol differs before administrator installation")


def recover_completed_output(directory, roots, key, inputs, environment):
    """Publish an audited completed build after its failed producer has stopped."""
    parent = directory / "outputs"
    if not parent.exists():
        return None
    for output in sorted(parent.iterdir()):
        operation = output.name
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}", operation):
            continue
        job = setup_directory(roots, operation)
        kernel = directory / "kernels" / operation
        required = [job / name for name in ("claim.json", "terminal.json", "worker.json",
                    "freebsd-guardian-inputs.json", "build-freebsd-guardian.json", "audit-freebsd-guardian-kernel.json")]
        required += [output / "kernel-inputs.json", kernel / "kernel-inputs.json"]
        if not all(path.is_file() and not path.is_symlink() for path in required):
            continue
        terminal = read_json(job / "terminal.json")
        if terminal.get("status") != "failed" or not terminal.get("lock_retained"):
            continue
        if any(live_identity(read_json(job / name)) for name in ("worker.json", "launcher.json") if (job / name).exists()):
            raise ValueError("cannot adopt a FreeBSD build while its producer is live")
        proof = read_json(job / "freebsd-guardian-inputs.json")
        if proof.get("operation") != operation or proof.get("fingerprint") != key or proof.get("inputs") != inputs:
            continue
        claim = read_json(job / "claim.json")
        digest = claim["request_sha256"]
        if claim["module"] != "lurker_env.environment.worker" or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("completed FreeBSD build has an invalid producer claim")
        request_path = Path(roots["work_root"]) / (digest + ".json")
        if sha256_file(request_path) != digest:
            raise ValueError("completed FreeBSD build request digest mismatch")
        request = read_json(request_path)
        if (request["operation"] != operation or request["action"] != "apply" or request["token"] != claim["token"]
                or request["tools_sha256"] != claim["tools_sha256"] or request["identity"]["system"] != "FreeBSD"
                or request["source"]["commit"] != proof["source"]["commit"]
                or request["source"]["tree"] != proof["source"]["tree"]):
            raise ValueError("completed FreeBSD build differs from its frozen request")
        records = []
        for name in ("build-freebsd-guardian", "audit-freebsd-guardian-kernel"):
            step = read_json(job / (name + ".json"))
            argv = step["argv"]
            if (step["id"] != name or step["status"] != "ready" or step["exit"] != 0 or step["owner"] != os.getuid()
                    or sha256_file(job / (name + ".log")) != step["log_sha256"]
                    or argv[argv.index("--output") + 1] != str(output if name.startswith("build-") else kernel)):
                raise ValueError("completed FreeBSD build has unconfirmed native steps")
            records.append(step)
        if records[0]["source"] != proof or records[1]["source"] != {"fingerprint": key}:
            raise ValueError("completed FreeBSD build has inconsistent input records")
        verify_output(output, proof, environment)
        receipt_path = kernel / "kernel-inputs.json"
        receipt = read_json(receipt_path)
        if sha256_file(receipt_path) != sha256_file(output / "kernel-inputs.json"):
            raise ValueError("completed FreeBSD kernel receipt changed")
        manifest = output / "host-tool.json"
        if receipt["base_manifest_sha256"] != sha256_file(manifest) or receipt["base_binary_sha256"] != sha256_file(output / "lklfuse"):
            raise ValueError("completed FreeBSD kernel audit differs from the output")
        files = artifact_inventory(kernel)
        actual = {name: value["sha256"] for name, value in files.items() if name != "kernel-inputs.json"}
        if actual != receipt["compiled_files"]:
            raise ValueError("completed FreeBSD kernel objects or headers changed")
        proof = proof | {"build": records[0], "audit": records[1], "tools_commit": request["tools_commit"],
                         "recovered_from": {"operation": operation, "request_sha256": digest},
                         "kernel": {"receipt_sha256": sha256_file(receipt_path), "compiler_sha256": receipt["compiler_sha256"],
                                    "configuration_sha256": receipt["configuration_sha256"],
                                    "object_sha256": receipt["compiled_files"]["lkl.o"]}}
        atomic_json(output / "lab-inputs.json", proof)
        atomic_json(directory / "selected-output.json", {"schema": 1, "fingerprint": key, "operation": operation,
                                                        "files": artifact_inventory(output)})
        return output, proof
    return None


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "FreeBSD":
        raise ValueError("the FreeBSD guardian recipe requires a native FreeBSD host")
    if apply:
        recipe = checkout_recipe(source)
        builder = recipe[0]
        release = release_inputs(source)
        key, inputs = fingerprint(source, recipe, context | {ROLE: release})
    else:
        key, inputs = (expected.get("fingerprint"), expected.get("inputs")) if expected else (None, None)
    installed = observe_installation(ROLE, "lklfuse")
    saved = read_json(Path(installed["manifest"]).parent / "lab-inputs.json") if installed else None
    accepted = bool(saved) and key is not None and (saved["fingerprint"] == key
                                                  or (apply and compatible_retained_inputs(saved["inputs"], inputs)))
    accepted = accepted and marker(installed["path"], environment)
    changes = []
    if accepted and Path(installed["path"]).is_symlink():
        if apply:
            output = Path(installed["manifest"]).parent
            step = install(ROLE, "lklfuse", output, lock, identity, journal, retained=True)
            if step["observed"]["changed"]:
                changes.append(step)
            installed = observe_installation(ROLE, "lklfuse")
            if installed is None or Path(installed["path"]).is_symlink() or not marker(installed["path"], environment):
                raise ValueError("FreeBSD guardian installation requires a protected regular executable")
        else:
            accepted = False
    record = {"schema": 1, "role": ROLE, "fingerprint": key, "inputs": inputs, "installed": installed}
    if accepted:
        record.update(fingerprint=saved["fingerprint"], inputs=saved["inputs"], requested_fingerprint=key, origin=saved,
                      reused="verified-installed-prerequisite")
    if not accepted and apply:
        free = shutil.disk_usage(roots["cache_root"]).free
        if free < RESERVE:
            return [], capability("host.freebsd-guardian", {"protocol": 5}, {"free_bytes": free, "required_bytes": RESERVE},
                                  False, "Provide 10 GiB free for the native FreeBSD guardian build."), record
        directory = private_directory(Path(roots["cache_root"]) / "prerequisites" / ROLE / key)
        selected = directory / "selected-output.json"
        if not selected.exists():
            recover_completed_output(directory, roots, key, inputs, environment)
        if selected.exists():
            selection = read_json(selected)
            operation = selection["operation"]
            if not re.fullmatch(r"[A-Za-z0-9-]+", operation) or selection["fingerprint"] != key:
                raise ValueError("invalid retained FreeBSD guardian build identity")
            output = directory / "outputs" / operation
            if artifact_inventory(output) != selection["files"]:
                raise ValueError("retained FreeBSD guardian output digest mismatch")
            proof = read_json(output / "lab-inputs.json")
            if proof["fingerprint"] != key:
                raise ValueError("retained FreeBSD guardian recipe identity mismatch")
        else:
            operation = lock["operation"]
            work = directory / "work" / operation
            fresh = not work.exists()
            private_directory(work)
            parent = private_directory(directory / "outputs")
            output = parent / operation
            proof = {"schema": 1, "fingerprint": key, "inputs": inputs, "source": source_record, "operation": operation}
            atomic_json(Path(journal) / "freebsd-guardian-inputs.json", proof)
            stage_archive(Path(roots["cache_root"]) / "downloads", work, release)
            step = command("build-freebsd-guardian", [host.tools["python"], str(Path(source) / builder),
                           "--guardian", "--work-dir", str(work), "--output", str(output)],
                           environment, journal, source=proof)
            proof = proof | {"build": step}
            verify_output(output, proof, environment)
            kernel_parent = private_directory(directory / "kernels")
            kernel_cache = kernel_parent / operation
            command("audit-freebsd-guardian-kernel", [host.tools["python"], str(Path(source) / builder),
                    "--work-dir", str(work), "--capture-kernel-from", str(output),
                    "--output", str(kernel_cache)], environment, journal, source={"fingerprint": key})
            receipt_path = kernel_cache / "kernel-inputs.json"
            kernel_receipt = read_json(receipt_path)
            proof["kernel"] = {"receipt_sha256": sha256_file(receipt_path), "compiler_sha256": kernel_receipt["compiler_sha256"],
                               "configuration_sha256": kernel_receipt["configuration_sha256"],
                               "object_sha256": kernel_receipt["compiled_files"]["lkl.o"]}
            shutil.copyfile(receipt_path, output / "kernel-inputs.json")
            atomic_json(output / "lab-inputs.json", proof)
            atomic_json(selected, {"schema": 1, "fingerprint": key, "operation": operation, "files": artifact_inventory(output)})
            if fresh:
                shutil.rmtree(work)
        verify_output(output, proof, environment)
        step = install(ROLE, "lklfuse", output, lock, identity, journal)
        if step["observed"]["changed"]:
            changes.append(step)
        installed = observe_installation(ROLE, "lklfuse")
        record["installed"] = installed
        accepted = installed is not None and not Path(installed["path"]).is_symlink() and marker(installed["path"], environment)
    return changes, capability("host.freebsd-guardian", {"protocol": 5, "fingerprint": record["fingerprint"]},
                               {"installation": installed}, accepted,
                               "Apply setup to build and install the approved native FreeBSD guardian."), record
