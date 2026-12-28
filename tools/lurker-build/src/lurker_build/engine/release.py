"""Build the complete Unix release and admit only a verified staging artifact."""

import hashlib
import os
import stat
from pathlib import Path
import re
import subprocess

from lurker_build.common.recipes import checkout_scripts
from lurker_build.common.records import atomic_bytes, bounded_regular_file, load_json, read_json, sha256_file
from lurker_build.common.source import private_directory
from lurker_build.engine.opensuse_go import opensuse_go_notices
from lurker_build.common.validation import digest
from lurker_build.engine.staging_cleanup import retire_unix_staging
from lurker_build.engine.source_check import source_clean
from lurker_build.engine.stage import BuildStopped, RELEASE_SECONDS, Stage


UNIX_SYSTEMS = {"Linux", "FreeBSD", "NetBSD", "OpenBSD", "DragonFly"}


def failed_build_stage(case, result, output, commit):
    """Publish a bounded diagnostic from the failed run's own verified build log."""
    if result['status'] != 'completed' or result['exit'] == 0:
        return result['published_log']
    try:
        lines = bounded_regular_file(result['log'], 2 * 1024**2).splitlines()
        summary = load_json(lines[-1])
        record = Path(summary['result'])
        run = re.fullmatch(r'run-[0-9]{8}T[0-9]{6}Z-([1-9][0-9]*)', record.parent.name)
        if (summary['status'] not in {'failed', 'cancelled'} or summary['source_commit'] != commit
                or summary['output'] != str(output) or record.name != 'result.json'
                or record != record.resolve(strict=True) or record.parent.parent != output.parent.resolve(strict=True)
                or run is None or run[1] != str(result['process']['pid'])):
            return result['published_log']
        native = load_json(bounded_regular_file(record, 1024**2))
        stage = native['stages'][-1]
        name = stage['name']
        if (native['schema'] != 1 or native['source_commit'] != commit or native['status'] != summary['status']
                or stage != load_json(lines[-2]) or stage['status'] == 'passed'
                or type(stage['exit_code']) is not int or stage['exit_code'] == 0
                or not isinstance(name, str) or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,63}', name) is None):
            return result['published_log']
        log = record.with_name(name + '.log')
        if stage['log'] != str(log):
            return result['published_log']
        with os.fdopen(os.open(log, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return result['published_log']
            checksum = hashlib.sha256()
            tail = b""
            for block in iter(lambda: stream.read(1024**2), b""):
                checksum.update(block)
                tail = (tail + block)[-16384:]
            if checksum.hexdigest() != stage['log_sha256']:
                return result['published_log']
    except (OSError, ValueError, IndexError, KeyError, TypeError, RecursionError):
        return result['published_log']
    diagnostic = tail.decode('utf-8', errors='replace').encode()
    published = case.add_log('native-build-failed-stage', diagnostic)
    case.add_evidence('native-build-failed-stage', {'stage': name, 'status': stage['status'],
                      'exit': stage['exit_code'], 'source_sha256': stage['log_sha256'],
                      'source_bytes': info.st_size, 'tail_only': info.st_size > 16384, 'log': published})
    if stage["status"] == "resource-stop" and stage["exit_code"] == 70:
        raise BuildStopped("BLOCKED", stage.get("diagnostic", "Insufficient storage during build"))
    if stage["status"] == "timeout" and stage["exit_code"] == 124:
        raise BuildStopped("ERROR", f"{name} timed out")
    return published


def build_unix(case, inputs, identity, cache_root, state):
    if identity.system not in UNIX_SYSTEMS:
        raise ValueError("this release adapter requires a native Unix packaging profile")
    source_clean(case, inputs)
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("staging verifier differs from the frozen suite archive")
    cache = private_directory(cache_root)
    output = case.work / "staged"
    seconds = case.seconds_left() if isinstance(case, Stage) else RELEASE_SECONDS
    argv = [inputs.tools["python"], str(checkout_scripts(inputs.source) / "packaging/build-unix.py"),
            "--source-commit", inputs.product["commit"], "--output", str(output), "--cache-root", str(cache),
            "--jobs", str(inputs.jobs), "--stage-timeout", str(seconds), "--minimum-free-mib", "2048"]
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
    build_env = environment.copy()
    if isinstance(case, Stage):
        build_env["LURKER_BUILD_PROGRESS"] = str(case.result_root.parent / "progress.json")
    result = case.operation("native-build-exit", argv, inputs.source, build_env)
    log = failed_build_stage(case, result, output, inputs.product["commit"])
    case.check("native-build-exit", result['exit'], argv=argv, exit_value=result['exit'], duration_ms=result['duration_ms'],
               log=log, failure_reason="timeout" if result['status'] == "timeout" else "assertion")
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
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_build.common.formats.unix_stage import main;raise SystemExit(main())"
    verifier = [inputs.tools["python"], "-c", code, str(inputs.tools_archive), "--archive", str(archive),
                "--sha256", announced, "--commit", inputs.product["commit"], "--system", identity.system,
                "--architecture", identity.arch, "--output", str(audit_path), "--source-root", str(inputs.source)]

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
