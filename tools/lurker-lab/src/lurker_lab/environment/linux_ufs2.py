"""Build the existing reviewed Linux UFS2 prerequisite from its public pin."""

from pathlib import Path
import shutil
import subprocess

from lurker_lab.common.downloads import extract_sdk, fetch_pinned
from lurker_lab.common.records import atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .build_inputs import compatible_retained_inputs, fingerprint
from .probes import capability
from .protected_install import artifact_inventory, install, observe_installation
from .sdk_steps import command


ROLE = "linux-ufs2"
REVISION = "ee5c4a447da98220a11edb69a225d51379afc4fb"
SOURCE = {"version": REVISION, "url": "https://codeload.github.com/realchonk/fuse-ufs/tar.gz/" + REVISION,
          "sha256": "b8b75a51a12f05090388f5aeff1f11b53f0482ab8299edfee7ccac40d4923243"}
PATCHES = ["native/linux-ufs2/retained-prerequisites.patch", "native/linux-ufs2/fragment-boundary.patch"]
RESERVE = 4 * 1024**3


def build(host, roots, source, directory, proof, environment, journal, lock):
    archive = fetch_pinned(SOURCE, Path(roots["cache_root"]) / "downloads")
    # A partial patch operation is never adopted. Each attempt has a new source tree.
    trees = private_directory(directory / "sources")
    tree = trees / lock["operation"]
    extract_sdk(archive, tree, root="fuse-ufs-" + REVISION,
                source_links={"fuse-ufs/README.md": "../README.md", "rufs/README.md": "../README.md"})
    upstream_file = tree / "rufs/src/ufs/balloc.rs"
    if sha256_file(upstream_file) != "917fc29e0abb2c761e90877978c06e65b1f6c46671bee13f95a4f3a084e89c53":
        raise ValueError("pinned UFS2 correction precondition differs")
    for index, name in enumerate(PATCHES, 1):
        command("patch-linux-ufs2-" + str(index), ["patch", "--batch", "--fuzz=0", "-d", str(tree),
                "-p1", "-i", str(Path(source) / name)], environment, journal, source={"path": name, "sha256": sha256_file(Path(source) / name)})
    env = environment | {"CARGO_TARGET_DIR": str(directory / "target"), "CARGO_BUILD_JOBS": str(host.build_jobs)}
    cargo = host.tools["cargo"]
    common = ["--manifest-path", str(tree / "Cargo.toml"), "--locked"]
    command("fetch-linux-ufs2", [cargo, "fetch", *common], env, journal, source=proof)
    command("check-linux-ufs2", [cargo, "check", *common, "-p", "rufs", "-p", "fuse-ufs",
            "--no-default-features", "-F", "Linux", "--offline"], env, journal, source=proof)
    command("test-linux-ufs2", [cargo, "test", *common, "-p", "rufs", "--lib", "--offline"], env, journal, source=proof)
    step = command("build-linux-ufs2", [cargo, "build", *common, "--release", "-p", "fuse-ufs",
                   "--no-default-features", "-F", "Linux", "--offline"], env, journal, source=proof)
    output = private_directory(directory / "output")
    shutil.copyfile(directory / "target/release/fuse-ufs", output / "fuse-ufs")
    (output / "fuse-ufs").chmod(0o755)
    shutil.copyfile(Path(source) / "native/linux-ufs2/LICENSE.fuse-ufs", output / "LICENSE.fuse-ufs")
    shutil.copyfile(tree / "Cargo.lock", output / "Cargo.lock")
    for name in PATCHES:
        shutil.copyfile(Path(source) / name, output / Path(name).name)
    atomic_json(output / "lab-inputs.json", proof | {"upstream": SOURCE, "build": step,
                                                    "binary_sha256": sha256_file(output / "fuse-ufs")})
    atomic_json(directory / "output-inventory.json", {"schema": 1, "fingerprint": proof["fingerprint"],
                                                     "files": artifact_inventory(output)})
    return output


def verify_output(output, key):
    saved = read_json(output / "lab-inputs.json")
    inventory = read_json(output.parent / "output-inventory.json")
    if (saved["fingerprint"] != key or inventory["fingerprint"] != key
            or sha256_file(output / "fuse-ufs") != saved["binary_sha256"]
            or artifact_inventory(output) != inventory["files"]):
        raise ValueError("retained UFS2 prerequisite output identity mismatch")


def prepare(host, identity, roots, source, source_record, context, environment, lock, journal, *, apply, expected=None):
    if identity.system != "Linux":
        raise ValueError("the Linux UFS2 prerequisite requires a native Linux host")
    key, inputs = fingerprint(source, ["native/linux-ufs2"], context | {"upstream": SOURCE}) if apply else (
        (expected.get("fingerprint"), expected.get("inputs")) if expected else (None, None))
    installed = observe_installation(ROLE, "fuse-ufs")
    saved = read_json(Path(installed["manifest"]).parent / "lab-inputs.json") if installed else None
    accepted = bool(saved) and key is not None and (saved["fingerprint"] == key
                                                  or (apply and compatible_retained_inputs(saved["inputs"], inputs)))
    if accepted:
        probe = subprocess.run([installed["path"], "--help"], env=environment, capture_output=True, timeout=30)
        accepted = probe.returncode == 0
    changes = []
    record = {"schema": 1, "role": ROLE, "fingerprint": key, "inputs": inputs, "installed": installed}
    if accepted:
        record.update(fingerprint=saved["fingerprint"], inputs=saved["inputs"], requested_fingerprint=key,
                      origin=saved, reused="verified-installed-prerequisite")
    if not accepted and apply:
        free = shutil.disk_usage(roots["cache_root"]).free
        if free < RESERVE:
            return [], capability("host.linux-ufs2", {"fingerprint": key}, {"free_bytes": free, "required_bytes": RESERVE},
                                  False, "Provide 4 GiB free for the native UFS2 prerequisite build."), record
        directory = private_directory(Path(roots["cache_root"]) / "prerequisites" / ROLE / key)
        proof = {"schema": 1, "fingerprint": key, "inputs": inputs, "source": source_record, "operation": lock["operation"]}
        output = directory / "output"
        if output.exists():
            verify_output(output, key)
        else:
            output = build(host, roots, source, directory, proof, environment, journal, lock)
            verify_output(output, key)
        step = install(ROLE, "fuse-ufs", output, lock, identity, journal)
        if step["observed"]["changed"]:
            changes.append(step)
        installed = observe_installation(ROLE, "fuse-ufs")
        record["installed"] = installed
        accepted = installed is not None
    observed = {"installation": installed}
    if installed and accepted:
        probe = subprocess.run([installed["path"], "--help"], env=environment, capture_output=True, timeout=30)
        observed["help_exit"] = probe.returncode
        accepted = probe.returncode == 0
    return changes, capability("host.linux-ufs2", {"fingerprint": record["fingerprint"], "help_exit": 0}, observed, accepted,
                               "Apply setup to build and install the pinned UFS2 driver with its reviewed corrections."), record
