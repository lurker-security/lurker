"""Install report dependencies privately from fixed, verified package inputs."""

import hashlib
from importlib.resources import files
import json
import os
from pathlib import Path
import shutil
import subprocess

from lurker_lab.common.downloads import fetch_pinned
from lurker_lab.common.jobs import process_identity
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .probes import capability, tool_environment
from .sdk_steps import observe


_retained = []
PROBE = '''import importlib.metadata as metadata,json,pathlib,sys
site=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(site))
import jinja2,markupsafe
assert all(pathlib.Path(module.__file__).resolve().is_relative_to(site.resolve()) for module in (jinja2,markupsafe))
print(json.dumps({name:metadata.version(name) for name in ('Jinja2','MarkupSafe','setuptools')},sort_keys=True))
'''
DMG_PROBE = '''import importlib.metadata as metadata,json,pathlib,sys,tempfile
site=pathlib.Path(sys.argv[1]);sys.path.insert(0,str(site))
import ds_store,mac_alias
assert all(pathlib.Path(module.__file__).resolve().is_relative_to(site.resolve()) for module in (ds_store,mac_alias))
with tempfile.TemporaryDirectory(prefix='lurker-dmg-runtime-') as temporary:
 root=pathlib.Path(temporary);payload=root/'probe.txt';payload.write_bytes(b'private DMG runtime probe')
 # Alias serialization belongs to the packager's HFS+ image. APFS file IDs
 # can exceed the 32-bit CNID fields in the legacy HFS alias format.
 assert isinstance(mac_alias.Alias.for_file(str(payload)),mac_alias.Alias)
 with ds_store.DSStore.open(str(root/'.DS_Store'),'w+') as store:store['.']['vstl']=('type',b'icnv')
 with ds_store.DSStore.open(str(root/'.DS_Store'),'r') as store:assert len(list(store))==1
print(json.dumps({name:metadata.version(name) for name in ('ds-store','mac-alias','setuptools')},sort_keys=True))
'''
RUNTIMES = {
    "report": {"role": "report-runtime", "capability": "report.runtime", "prefix": "report", "probe": PROBE,
               "filename": "report_inputs.json", "packages": ("Jinja2", "MarkupSafe")},
    "macos-dmg": {"role": "macos-dmg-runtime", "capability": "build.macos-dmg-runtime", "prefix": "macos-dmg", "probe": DMG_PROBE,
                  "filename": "macos_dmg_inputs.json", "packages": ("ds-store", "mac-alias")},
}


def inputs(kind="report"):
    if kind not in RUNTIMES:
        raise ValueError("unknown private Python runtime")
    specification = RUNTIMES[kind]
    value = json.loads(files("lurker_lab.environment").joinpath(specification["filename"]).read_bytes())
    if value.get("schema") != 1 or set(value.get("packages", {})) != {"pip", "setuptools", *specification["packages"]}:
        raise ValueError("invalid private Python dependency lock")
    return value


def package_fingerprint(lock):
    selected = {"manager": lock.get("manager"), "packages": lock["packages"]}
    if "cohort" in lock:
        selected["native_cohort"] = lock["cohort"]["accepted"]
    return hashlib.sha256(json_bytes(selected)).hexdigest()


def inventory(site):
    if Path(site).is_symlink() or not Path(site).is_dir():
        raise ValueError("private report runtime must be a real directory")
    result = {}
    for path in sorted(Path(site).rglob("*")):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("private report runtime contains a link or special file")
        if "__pycache__" in path.parts or path.suffix in {".pyc", ".pyo"}:
            raise ValueError("private report runtime contains unverified bytecode")
        if path.is_file():
            if path.stat().st_nlink != 1:
                raise ValueError("private report runtime contains a hardlink")
            result[str(path.relative_to(site))] = {"sha256": sha256_file(path), "mode": path.stat().st_mode & 0o777}
    if not result:
        raise ValueError("private report runtime has no installed files")
    return result


def native_step(label, argv, environment, journal):
    root = Path(journal) / label
    root.mkdir(mode=0o700)
    atomic_json(root / "intent.json", {"schema": 1, "argv": argv, "owner": os.getuid()})
    with (root / "native.log").open("xb") as output:
        process = subprocess.Popen(argv, env=environment, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT,
                                   start_new_session=True, close_fds=True)
        identity = {"pid": process.pid, "signature": process_identity(process.pid)}
        atomic_json(root / "process.json", identity)
        try:
            code = process.wait(timeout=7200)
        except subprocess.TimeoutExpired:
            _retained.append(process)
            atomic_json(root / "result.json", {"schema": 1, "status": "retained", "process": identity})
            raise RuntimeError("report runtime operation exceeded its deadline; retain the original process and machine lock")
    result = {"schema": 1, "status": "ready" if code == 0 else "failed", "exit": code, "process": identity,
              "log_sha256": sha256_file(root / "native.log")}
    atomic_json(root / "result.json", result)
    if code != 0:
        raise RuntimeError("native report runtime operation failed; inspect its fixed operation log")


def probe(python, site, environment, kind="report"):
    result = subprocess.run([python, "-I", "-B", "-c", RUNTIMES[kind]["probe"], str(site)], env=environment, capture_output=True, text=True, timeout=30)
    if result.returncode != 0:
        raise ValueError("private report runtime failed its native import probe")
    return json.loads(result.stdout)


def prepare(host, identity, profile, cache, journal, *, apply, packages_sha256, kind="report"):
    if kind not in RUNTIMES or kind == "macos-dmg" and identity.system != "Darwin":
        raise ValueError("private Python runtime does not match this native host")
    specification = RUNTIMES[kind]
    environment = {name: value for name, value in tool_environment(host, profile).items()
                   if name in {"HOME", "PATH", "TMPDIR", "CC", "CXX", "CFLAGS", "CPPFLAGS", "LDFLAGS", "LIBRARY_PATH", "CPATH"}}
    environment.update(PYTHONDONTWRITEBYTECODE="1", LC_ALL="C", LANG="C", TZ="UTC")
    python = host.tools.get("python")
    python_record = observe(python, ["--version"], environment)
    if python_record.get("exit") != 0:
        return None, [], capability(specification["capability"], {"ready": True}, {"ready": False}, False, "Restore the selected Python interpreter.")
    source = inputs(kind)
    context = {"python": python_record, "profile_sha256": profile["sha256"], "packages_sha256": packages_sha256, "inputs": source}
    key = hashlib.sha256(json_bytes(context)).hexdigest()
    parent = Path(cache) / specification["role"]
    destination, changes = parent / key, []
    site = destination / "site-packages"
    installation = destination / "installation.json"
    expected_versions = {name: source["packages"][name]["version"] for name in (*specification["packages"], "setuptools")}
    if installation.exists():
        private_directory(destination)
        record = read_json(installation)
        if record.get("context") != context or record.get("files") != inventory(site) or record.get("versions") != probe(python, site, environment, kind):
            raise ValueError("private report runtime differs from its installation receipt")
    elif not apply:
        return None, [], capability(specification["capability"], expected_versions, {"ready": False}, False, "Apply setup to install the private Python runtime.")
    else:
        if destination.exists() or destination.is_symlink():
            raise ValueError("incomplete report runtime requires reconciliation; no reset or second installer is permitted")
        downloaded = {name: fetch_pinned(value, Path(cache) / "downloads") for name, value in source["packages"].items()}
        private_directory(parent)
        private_directory(destination)
        local = private_directory(destination / "inputs")
        paths = {}
        for name, archive in downloaded.items():
            target = local / source["packages"][name]["filename"]
            shutil.copyfile(archive, target)
            if sha256_file(target) != source["packages"][name]["sha256"]:
                raise ValueError("report runtime source changed during private staging")
            paths[name] = target
        private_directory(site)
        atomic_json(destination / "claim.json", context)
        environment["PYTHONPATH"] = str(site)
        bootstrap = "import sys;sys.path[:0]=[sys.argv.pop(1),sys.argv.pop(1)];from pip._internal.cli.main import main;raise SystemExit(main())"
        command = [python, "-I", "-B", "-c", bootstrap, str(paths["pip"]), str(site), "--isolated", "install", "--no-index", "--no-deps",
                   "--no-build-isolation", "--no-compile", "--no-cache-dir", "--disable-pip-version-check", "--target", str(site)]
        native_step(specification["prefix"] + "-build-tools", [*command, str(paths["setuptools"])], environment, journal)
        native_step(specification["prefix"] + "-packages", [*command, *(str(paths[name]) for name in specification["packages"])], environment, journal)
        versions = probe(python, site, environment, kind)
        if versions != expected_versions:
            raise ValueError("native report runtime versions differ from their fixed inputs")
        record = {"schema": 1, "context": context, "python": python, "site": str(site), "versions": versions, "files": inventory(site)}
        atomic_json(installation, record)
        changes.append({"id": specification["role"], "owner": identity.uid, "status": "ready", "path": str(site),
                        "inputs_sha256": hashlib.sha256(json_bytes(source)).hexdigest(), "observed": versions})
    ready = record["versions"] == expected_versions
    return record, changes, capability(specification["capability"], expected_versions, record["versions"], ready, "Restore the private Python runtime inputs.")
