"""Build a BSD PKG and verify it against independent staged and native inputs."""

import hashlib

from lurker_lab.common.recipes import checkout_scripts
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.formats.bsd_payload import validate_bsd_files
from lurker_lab.common.recipes.pkg_inputs import observe_inputs
from lurker_lab.common.formats.pkg_package import validate_files
from lurker_lab.common.validation import digest


def payload_expectations(staged, product, identity):
    observation = staged["observation"]
    manifest = observation["manifest"]
    prefix = {"FreeBSD": "usr/local/", "DragonFly": "usr/local/", "NetBSD": "usr/pkg/", "OpenBSD": "usr/local/"}.get(identity.system)
    if (observation.get("valid") is not True or observation["archive_sha256"] != staged["sha256"]
            or observation["source_commit"] != product["commit"] or manifest["source_commit"] != product["commit"]
            or prefix is None or manifest["os"] != identity.system
            or manifest["architecture"] != identity.arch):
        raise ValueError("native PKG requires the verified stage for this product and native platform")
    files = {prefix + name: dict(record) for name, record in manifest["files"].items()}
    files[prefix + "share/lurker/manifest.json"] = {"sha256": digest(observation["manifest_sha256"]), "executable": False}
    if identity.system in {"NetBSD", "OpenBSD"}:
        validate_bsd_files(files, prefix)
    else:
        validate_files(files)
    return files


def build_pkg(case, inputs, identity, state):
    if identity.system not in {"FreeBSD", "DragonFly"}:
        raise ValueError("native PKG packaging requires FreeBSD or DragonFly")
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("native package verifier differs from the frozen suite archive")
    staged = state["staged"]
    files = payload_expectations(staged, inputs.product, identity)
    if sha256_file(staged["archive"]) != staged["sha256"]:
        raise ValueError("verified native staging archive changed before packaging")
    version = case.recipe["parameters"]["version"]
    package = case.work / ("lurker-" + version + ".pkg")
    argv = [inputs.tools["python"], str(checkout_scripts(inputs.source) / "packaging/build-bsd-package.py"), "--archive", str(staged["archive"]),
            "--sha256", staged["sha256"], "--commit", inputs.product["commit"], "--version", version, "--output", str(package)]
    environment = inputs.environment | {"PYTHONDONTWRITEBYTECODE": "1"}
    case.command("native-package-exit", argv, inputs.source, environment)
    if package.is_symlink() or not package.is_file() or package.stat().st_nlink != 1:
        case.add_evidence("native-package-layout", {"valid": False})
        case.check("native-package-valid", False)
    package_sha = sha256_file(package)
    case.artifact_sha256 = package_sha
    state.setdefault("artifacts", []).append({"name": "B05-native-pkg", "kind": "package", "sha256": package_sha, "bytes": package.stat().st_size})
    try:
        native = observe_inputs(case, inputs, identity, staged["observation"]["manifest"])
    except (OSError, ValueError, KeyError, TypeError) as error:
        case.add_evidence("native-package-inputs-invalid", {"valid": False, "error": str(error)})
        case.check("native-package-valid", False)
    request, output, audited = case.work / "package-request.json", case.work / "package-audit.json", {}
    atomic_json(request, {"package": str(package), "sha256": package_sha, "files": files, "version": version,
                          "system": identity.system, "abi": native["abi"], "altabi": native["altabi"],
                          "osreldate": native["osreldate"], "dependencies": native["dependencies"]})
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.common.formats.pkg_package import main;raise SystemExit(main())"
    verifier = [inputs.tools["python"], "-I", "-B", "-c", code, str(inputs.tools_archive), "--request", str(request), "--output", str(output)]

    def observe(result):
        if output.is_file():
            audited.update(read_json(output))
        case.add_evidence("native-package-audit", audited)
        return result["exit"] == 0 and audited.get("valid") is True and audited.get("sha256") == package_sha

    case.command("native-package-valid", verifier, inputs.source, environment, observe=observe)
    data = package.read_bytes()
    if hashlib.sha256(data).hexdigest() != package_sha:
        raise ValueError("verified native PKG changed before publication")
    relative = "evidence/" + case.prefix + "-candidate.pkg"
    destination = case.result_root / relative
    if destination.exists():
        raise ValueError("native PKG already has a published identity")
    atomic_bytes(destination, data)
    case.evidence.append(relative)
    candidate = {"path": destination, "sha256": package_sha, "bytes": len(data), "files": files,
                 "version": version, "abi": native["abi"], "altabi": native["altabi"], "system": identity.system,
                 "osreldate": native["osreldate"], "dependencies": native["dependencies"], "observation": audited}
    state["candidate"] = candidate
    return candidate
