"""Build a native DEB and bind its payload to independently verified inputs."""

import hashlib
import re

from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.validation import digest


ASSETS = {"extras/linux/io.lurker.desktop.desktop": "usr/share/applications/io.lurker.desktop.desktop",
          "extras/assets/lurker.png": "usr/share/pixmaps/lurker.png"}


def payload_expectations(staged, assets):
    observation = staged["observation"]
    if observation.get("valid") is not True or observation["archive_sha256"] != staged["sha256"]:
        raise ValueError("native packaging requires a verified staging observation")
    if set(assets) != set(ASSETS):
        raise ValueError("native packaging requires the frozen Linux integration assets")
    files = {"usr/lib/lurker/" + name: dict(record) for name, record in observation["manifest"]["files"].items()}
    files["usr/lib/lurker/share/lurker/manifest.json"] = {"sha256": digest(observation["manifest_sha256"]), "executable": False}
    for source, destination in ASSETS.items():
        files[destination] = {"sha256": digest(assets[source]), "executable": False}
    for name in ("lurker", "lurker-desktop"):
        files["usr/bin/" + name] = {"symlink": "../lib/lurker/bin/" + name}
    return files


def glibc_floor(manifest):
    versions = []
    for binary in manifest["native_dependencies"]:
        if binary["bundled"]:
            for dependency in binary["dependencies"]:
                for version in dependency["required_versions"]:
                    if re.fullmatch(r"GLIBC_[0-9]+(?:\.[0-9]+)+", version):
                        versions.append(tuple(map(int, version[6:].split("."))))
    if not versions:
        raise ValueError("verified staging has no glibc version requirements")
    return ".".join(map(str, max(versions)))


def build_deb(case, inputs, identity, state, assets):
    if identity.system != "Linux" or identity.distribution not in {"debian", "ubuntu"}:
        raise ValueError("native DEB packaging requires Debian or Ubuntu")
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("package verifier differs from the frozen suite archive")
    staged = state["staged"]
    files = payload_expectations(staged, assets)
    for source, expected in assets.items():
        if sha256_file(inputs.source / source) != expected:
            raise ValueError("Linux integration asset differs from the frozen source identity")
    version = case.recipe["parameters"]["version"]
    architecture = {"x86_64": "amd64", "aarch64": "arm64"}[identity.arch]
    package = case.work / "candidate.deb"
    argv = [inputs.tools["python"], str(inputs.source / "scripts/build-linux-package.py"), "--archive", str(staged["archive"]),
            "--sha256", staged["sha256"], "--source-commit", inputs.product["commit"], "--version", version, "--output", str(package)]
    environment = inputs.environment | {"PYTHONDONTWRITEBYTECODE": "1"}
    case.command("native-package-exit", argv, inputs.source, environment)
    if package.is_symlink() or not package.is_file() or package.stat().st_nlink != 1:
        case.add_evidence("native-package-layout", {"valid": False})
        case.check("native-package-valid", False)
    package_sha = sha256_file(package)
    case.artifact_sha256 = package_sha
    state.setdefault("artifacts", []).append({"name": "B05-native-deb", "kind": "package", "sha256": package_sha, "bytes": package.stat().st_size})
    request, output, audited = case.work / "package-request.json", case.work / "package-audit.json", {}
    atomic_json(request, {"package": str(package), "sha256": package_sha, "files": files, "version": version,
                          "architecture": architecture, "scratch": str(case.work / "package-audit"),
                          "glibc_floor": glibc_floor(staged["observation"]["manifest"])})
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.common.deb_package import main;raise SystemExit(main())"
    verifier = [inputs.tools["python"], "-c", code, str(inputs.tools_archive), "--request", str(request), "--output", str(output)]

    def observe(result):
        if output.is_file():
            audited.update(read_json(output))
        case.add_evidence("native-package-audit", audited)
        if audited.get("timed_out") is True:
            case.retained.append({"kind": "process", **audited["retained"], "operation": str(case.work / "package-audit")})
            case.cleanup = "unknown"
        return result["exit"] == 0 and audited.get("valid") is True and audited.get("sha256") == package_sha

    case.command("native-package-valid", verifier, inputs.source, environment, observe=observe)
    data = package.read_bytes()
    if hashlib.sha256(data).hexdigest() != package_sha:
        raise ValueError("verified native package changed before publication")
    relative = "evidence/" + case.prefix + "-candidate.deb"
    destination = case.result_root / relative
    if destination.exists():
        raise ValueError("native package already has a published identity")
    atomic_bytes(destination, data)
    case.evidence.append(relative)
    candidate = {"path": destination, "sha256": package_sha, "bytes": len(data), "files": files,
                 "version": version, "architecture": architecture, "observation": audited}
    state["candidate"] = candidate
    return candidate
