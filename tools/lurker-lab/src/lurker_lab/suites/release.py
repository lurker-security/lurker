"""Build the complete Unix release and admit only a verified staging artifact."""

import hashlib
import subprocess

from lurker_lab.common.records import atomic_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from .bsd_build_prerequisites import bsd_build_prerequisites
from .opensuse_go import opensuse_go_notices
from .schema import digest
from .staging_cleanup import retire_unix_staging
from .workspace import source_clean


UNIX_SYSTEMS = {"Linux", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly"}


def build_unix(case, inputs, identity, cache_root, state):
    if identity.system not in UNIX_SYSTEMS:
        raise ValueError("this release adapter requires a native Unix packaging profile")
    source_clean(case, inputs)
    bsd_build_prerequisites(case, inputs, identity)
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("staging verifier differs from the frozen suite archive")
    cache = private_directory(cache_root)
    output = case.work / "staged"
    argv = [inputs.tools["python"], str(inputs.source / "scripts/build-unix.py"),
            "--source-commit", inputs.product["commit"], "--output", str(output), "--cache-root", str(cache),
            "--jobs", str(inputs.jobs), "--stage-timeout", str(case.recipe["timeout_seconds"]), "--minimum-free-mib", "2048"]
    for backend in case.recipe["parameters"]["backends"]:
        argv.extend(["--select", backend])
    environment = inputs.environment | {"PYTHONDONTWRITEBYTECODE": "1"}
    if getattr(identity, "host_id", None) == "opensuse" and "gocryptfs" in case.recipe["parameters"]["backends"]:
        try:
            notices = opensuse_go_notices(inputs)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
            case.block("setup", {"capability": "go-runtime-license", "error": str(error)})
        if notices is not None:
            case.add_evidence("go-runtime-notices", notices)
            environment["LURKER_GO_LICENSE_DIR"] = notices["directory"]
    case.command("native-build-exit", argv, inputs.source, environment)
    archive, checksum = output / "package.tar.gz", output / "package.sha256"
    layout = {"archive_exists": archive.is_file(), "checksum_exists": checksum.is_file(),
              "archive_inside_work": archive.resolve().is_relative_to(case.work.resolve()),
              "checksum_inside_work": checksum.resolve().is_relative_to(case.work.resolve()),
              "archive_is_link": archive.is_symlink(), "checksum_is_link": checksum.is_symlink()}
    case.add_evidence("staging-layout", layout)
    if not (layout["archive_exists"] and layout["checksum_exists"] and layout["archive_inside_work"]
            and layout["checksum_inside_work"] and not layout["archive_is_link"] and not layout["checksum_is_link"]):
        case.check("staged-manifest-valid", False)
    actual_sha = sha256_file(archive)
    case.artifact_sha256 = actual_sha
    state.setdefault("artifacts", []).append({"name": "B04-staged-archive", "kind": "staged",
                                             "sha256": actual_sha, "bytes": archive.stat().st_size})
    declared = checksum.read_bytes() if checksum.stat().st_size <= 4096 else b""
    tokens = declared.decode("utf-8", errors="replace").split()
    try:
        if len(tokens) != 2 or tokens[1] != "package.tar.gz":
            raise ValueError("unexpected staging checksum record")
        announced = digest(tokens[0])
    except ValueError:
        case.add_evidence("staging-checksum", {"valid": False})
        case.check("staged-manifest-valid", False)
    audit_path, audited = case.work / "stage-audit.json", {}
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.unix_stage import main;raise SystemExit(main())"
    verifier = [inputs.tools["python"], "-c", code, str(inputs.tools_archive), "--archive", str(archive),
                "--sha256", announced, "--commit", inputs.product["commit"], "--system", identity.system,
                "--architecture", identity.arch, "--output", str(audit_path)]

    def observed(result):
        if audit_path.is_file():
            audited.update(read_json(audit_path))
        case.add_evidence("staging-audit", audited)
        return result["exit"] == 0 and audited.get("valid") is True and audited.get("archive_sha256") == actual_sha

    case.command("staged-manifest-valid", verifier, inputs.source, environment, observe=observed)
    case.check("staged-products", audited["products"])
    case.check("backend-set", audited["backends"])
    data = archive.read_bytes()
    if hashlib.sha256(data).hexdigest() != actual_sha:
        raise ValueError("verified staging archive changed before publication")
    relative = "evidence/" + case.prefix + "-staged.tar.gz"
    destination = case.result_root / relative
    if destination.exists():
        raise ValueError("staging artifact already has a published identity")
    atomic_bytes(destination, data)
    case.evidence.append(relative)
    state["staged"] = {"archive": destination, "sha256": actual_sha, "observation": audited}
    retirement = retire_unix_staging(case.work, destination, actual_sha, eligible=not case.retained)
    case.add_evidence("staging-retirement", retirement)
    case.cleanup = "clean" if retirement["clean"] else "retained"
