"""Build the approved native FreeBSD guardian with independently fixed pins."""

from pathlib import Path
import re
import shutil
import subprocess

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .build_inputs import compatible_retained_inputs, fingerprint
from .probes import capability
from .protected_install import artifact_inventory, install, observe_installation
from .sdk_steps import command


ROLE = "freebsd-guardian"
RESERVE = 10 * 1024**3
RECIPES = ["scripts/build-freebsd-lkl.py", "native/freebsd/lkl", "native/lkl"]
GUARDIAN_INPUTS = ("native/lkl/guardian-protocol.h", "native/lkl/guardian-runtime.h",
                   "native/freebsd/lkl/guardian-platform.h", "native/freebsd/lkl/guardian-service.h",
                   "native/freebsd/lkl/guardian-native.h", "native/freebsd/lkl/guardian-worker.h",
                   "native/freebsd/lkl/guardian-launch.h")
PINS = {"source_revision": "86dd3afb590eccc1903611bdaa8bac87757eb80d",
        "source_sha256": "d63cccf64ab8938389b0054e3e68ee467100bfc98475b1864ab7dac542d51317",
        "port_revision": "46cf3d9696491c61d91ecd22db11c7f7c1e62c24",
        "host_patch_sha256": "4fd6e10bbd70b132c0c0742acd574eec458d2f16725406c65a4f738e32ec10f6",
        "guardian_patch_sha256": "19552a495f841b3f0b86ec8ef5e16f0ecf1a1c0419a96f3f59c413a336cfeacb",
        "protocol": "freebsd-lkl-host-io-1", "guardian_protocol": "freebsd-lkl-guardian-5"}


def marker(path, environment):
    result = subprocess.run([str(path), "--freebsd-guardian-version"], capture_output=True, text=True, env=environment, timeout=30)
    return result.returncode == 0 and result.stdout.strip() == PINS["guardian_protocol"]


def verify_output(output, proof, environment):
    manifest = read_json(output / "host-tool.json")
    if any(manifest.get(name) != value for name, value in PINS.items()):
        raise ValueError("FreeBSD guardian output differs from its approved source and protocol pins")
    if set(manifest["guardian_inputs"]) != set(GUARDIAN_INPUTS):
        raise ValueError("FreeBSD guardian output has an incomplete header input set")
    for name, digest in manifest["guardian_inputs"].items():
        if proof["inputs"]["files"].get(name) != digest:
            raise ValueError("FreeBSD guardian header input differs from the verified recipe")
    if sha256_file(output / "lklfuse") != manifest["binary_sha256"] or not marker(output / "lklfuse", environment):
        raise ValueError("FreeBSD guardian binary or protocol differs before administrator installation")


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "FreeBSD":
        raise ValueError("the FreeBSD guardian recipe requires a native FreeBSD host")
    key, inputs = fingerprint(source, RECIPES, context | {"approved_pins": PINS}) if apply else (
        (expected.get("fingerprint"), expected.get("inputs")) if expected else (None, None))
    installed = observe_installation(ROLE, "lklfuse")
    saved = read_json(Path(installed["manifest"]).parent / "lab-inputs.json") if installed else None
    accepted = bool(saved) and key is not None and (saved["fingerprint"] == key
                                                  or (apply and compatible_retained_inputs(saved["inputs"], inputs)))
    accepted = accepted and marker(installed["path"], environment)
    changes = []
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
            work = private_directory(directory / "work" / operation)
            parent = private_directory(directory / "outputs")
            output = parent / operation
            proof = {"schema": 1, "fingerprint": key, "inputs": inputs, "source": source_record, "operation": operation}
            atomic_json(Path(journal) / "freebsd-guardian-inputs.json", proof)
            step = command("build-freebsd-guardian", [host.tools["python"], str(Path(source) / "scripts/build-freebsd-lkl.py"),
                           "--guardian", "--cc", "/usr/local/bin/gcc14", "--work-dir", str(work), "--output", str(output)],
                           environment, journal, source=proof)
            proof = proof | {"build": step}
            verify_output(output, proof, environment)
            kernel_parent = private_directory(directory / "kernels")
            kernel_cache = kernel_parent / operation
            command("audit-freebsd-guardian-kernel", [host.tools["python"], str(Path(source) / "scripts/build-freebsd-lkl.py"),
                    "--work-dir", str(work), "--cc", "/usr/local/bin/gcc14", "--capture-kernel-from", str(output),
                    "--output", str(kernel_cache)], environment, journal, source={"fingerprint": key})
            receipt_path = kernel_cache / "kernel-inputs.json"
            kernel_receipt = read_json(receipt_path)
            proof["kernel"] = {"receipt_sha256": sha256_file(receipt_path), "compiler_sha256": kernel_receipt["compiler_sha256"],
                               "configuration_sha256": kernel_receipt["configuration_sha256"],
                               "object_sha256": kernel_receipt["compiled_files"]["lkl.o"]}
            shutil.copyfile(receipt_path, output / "kernel-inputs.json")
            atomic_json(output / "lab-inputs.json", proof)
            atomic_json(selected, {"schema": 1, "fingerprint": key, "operation": operation, "files": artifact_inventory(output)})
        verify_output(output, proof, environment)
        step = install(ROLE, "lklfuse", output, lock, identity, journal)
        if step["observed"]["changed"]:
            changes.append(step)
        installed = observe_installation(ROLE, "lklfuse")
        record["installed"] = installed
        accepted = installed is not None and marker(installed["path"], environment)
    return changes, capability("host.freebsd-guardian", {"protocol": 5, "fingerprint": record["fingerprint"]},
                               {"installation": installed}, accepted,
                               "Apply setup to build and install the approved native FreeBSD guardian."), record
