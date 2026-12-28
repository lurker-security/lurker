"""Detached, single-release Build worker for a previously identified native host."""

from functools import partial
import os
from pathlib import Path
import re
import subprocess
import sys

from lurker_build.engine.artifact_file import publish_artifact
from lurker_build.common.source import private_directory
from lurker_build.common.layout import build_directory, prepare_layout
from lurker_build.common.build_cleanup import retire_build_target
from lurker_build.common.build_temporary import prepare_temporary, retire_temporary
from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common.control import Control
from lurker_build.common.inventory import Host
from lurker_build.common.transport.jobs import start_worker
from lurker_build.common.transport.local import LocalTransport
from lurker_build.common.lock import HostLock
from lurker_build.common.recipes.macos_inputs import ASSETS as MAC_ASSETS
from lurker_build.common.checks.physical_mac import hardware_problem
from lurker_build.common.records import atomic_json, read_json, sha256_file
from lurker_build.common.transport.ssh import IDENTITY_PROBE, Identity, parse_identity
from lurker_build.common.validation import digest, fields, integer, seconds_left, timestamp
from lurker_build.common.version import tools_identity
from .deb_build import ASSETS as LINUX_ASSETS
from .netbsd_build import HAMMER2_ARTIFACT
from .pipeline import package_name, produce
from .prerequisites import ProbeTimeout
from .stage import BuildStopped, redact
from .validation import CONTROLS, validate_sources
from .workspace import check_space, checkout, observe


def validate(request, job, local):
    fields(request, "schema operation host identity token python product bundle tools_path tools_sha256 "
                    "tools_commit lockfile_sha256 assets dependencies target version deadline controls")
    if (type(request["schema"]) is not int or request["schema"] != 1 or request["controls"] not in ([], list(CONTROLS))
            or not re.fullmatch(r"build-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", request["operation"])
            or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){2}", request["version"])
            or Path(request["python"]).resolve() != Path(sys.executable).resolve()):
        raise ValueError("invalid Build worker request")
    host = Host(**request["host"])
    identity = Identity(**request["identity"])
    roots = host.resolved_roots(identity.home)
    work = Path(roots["work_root"]) / request["operation"]
    if (job != build_directory(roots, request["operation"]) or host.devices or host.allow_reboot
            or host.allow_physical_device_tests or host.allow_hardware_stress_tests
            or integer(host.build_jobs, 1) > 256):
        raise ValueError("unexpected native Build assignment")
    product = request["product"]
    fields(product, "commit tree ref sha256 bytes")
    digest(product["tree"], git=True)
    digest(product["commit"], git=True)
    digest(request["lockfile_sha256"])
    expected = work / (digest(product["sha256"]) + ".bundle")
    tools = work / (digest(request["tools_sha256"]) + ".zip")
    if (Path(request["bundle"]) != expected or expected.is_symlink()
            or expected.stat().st_size != integer(product["bytes"], 1) or sha256_file(expected) != product["sha256"]
            or Path(request["tools_path"]) != tools or tools.is_symlink() or sha256_file(tools) != request["tools_sha256"]
            or tools_identity()["commit"] != request["tools_commit"]):
        raise ValueError("Build inputs differ from the frozen assignment")
    if parse_identity(host, local.run(["/bin/sh", "-c", IDENTITY_PROBE]).stdout) != identity:
        raise ValueError("Build machine identity changed")
    problem = hardware_problem(local, host, identity)
    if problem:
        raise BuildStopped("BLOCKED", problem)
    if timestamp(request["deadline"]) <= utc_now():
        raise ValueError("Build deadline expired")
    return host, identity, roots


def compiler_data_limit():
    """Use the OpenBSD login class allowance in this detached worker only."""
    import resource

    soft, hard = resource.getrlimit(resource.RLIMIT_DATA)
    limit = 4 * 1024**3
    if hard != resource.RLIM_INFINITY:
        limit = min(limit, hard)
    if soft != resource.RLIM_INFINITY and soft < limit:
        resource.setrlimit(resource.RLIMIT_DATA, (limit, hard))
    return {"initial": soft, "hard": hard, "effective": resource.getrlimit(resource.RLIMIT_DATA)[0]}


def execute(request, job):
    local = LocalTransport()
    report = {"schema": 1, "operation": request["operation"], "host": request["host"]["id"],
              "status": "ERROR", "started": utc_text(utc_now()), "stages": [], "retained": [],
              "lock_retained": True, "package": None}
    lock = temporary = None
    control = Control(job)

    def checkpoint():
        if control.checkpoint(lambda: seconds_left(request["deadline"])) == "abort":
            raise BuildStopped("ABORTED", "Aborted by operator")

    try:
        host, identity, roots = validate(request, job, local)
        report["identity"] = {key: request["identity"][key] for key in
                              ("system", "arch", "release", "distribution", "distribution_release", "machine")}
        owner = HostLock(local, identity, request["token"], request["operation"])
        owner.acquire()
        lock = owner
        checkpoint()
        if identity.system == "OpenBSD":
            report["compiler_data_limit"] = compiler_data_limit()
        prepare_layout(roots, "temp_root", "cache_root")
        temporary = prepare_temporary(roots.get("temp_root"))
        atomic_json(job / "temporary.json", temporary)
        source = bool(request.get("controls"))
        names = MAC_ASSETS if host.id == "macos" else LINUX_ASSETS if identity.system == "Linux" else ()
        if not source:
            missing = sorted(set(names) - request["assets"].keys())
            if missing:
                raise BuildStopped("BLOCKED", "Missing packaging inputs " + ", ".join(missing))
        selected, env, runtimes = observe(job, host, identity, roots, request["python"], temporary["path"], report,
                                         profile=request["target"], source=source,
                                         deadline=None if source else request["deadline"])
        space = partial(check_space, job, roots, temporary["path"], env, report=report)
        checkpoint()
        space("checkout")
        inputs = checkout(job, request, roots, selected, env)
        checkpoint()
        if source:
            validate_sources(job, inputs, identity, roots, request, report, space)
        else:
            info = inputs.source.lstat()
            report["checkout_identity"] = [info.st_dev, info.st_ino]
            assets = {name: request["assets"][name] for name in names}
            path, record = produce(job, inputs, identity, Path(roots["cache_root"]) / "product-builds",
                                   assets, runtimes, request["version"], request["deadline"], report, space)
            checkpoint()
            release = private_directory(roots["package_root"]) / request["operation"]
            release.mkdir(mode=0o700)
            private_directory(release / host.id)
            publish_artifact(path, release / package_name(host.id), record["sha256"])
            if host.id == "netbsd":
                companion = report["hammer2"]
                publish_artifact(job / "output" / HAMMER2_ARTIFACT, release / companion["path"], companion["sha256"])
            atomic_json(release / "manifest.json", {"schema": 1, "packages": {host.id: record}})
            report.update(status="PASS", package=record, artifact=str(path.relative_to(job / "output")))
    except BuildStopped as error:
        report.update(status=error.status, problem=redact(str(error)))
    except ProbeTimeout as error:
        report["retained"].append(error.retained)
        report["problem"] = redact(str(error))
    except Exception as error:
        report["problem"] = redact(f"{type(error).__name__}: {error}")
    if lock is not None:
        cleanup = {"target": retire_build_target(job, eligible=not report["retained"]),
                   "temporary": retire_temporary(temporary, eligible=not report["retained"], temp_root=roots.get("temp_root"))}
        report["cleanup"] = cleanup
        if not report["retained"] and all(item["clean"] for item in cleanup.values()):
            try:
                lock.release()
                report["lock_retained"] = False
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                report["retained"].append({"kind": "host-lock", "problem": redact(str(error))})
        if report["lock_retained"] and report["status"] != "FAIL":
            report.update(status="ERROR", problem=report.get("problem", "Build cleanup incomplete"))
    report["ended"] = utc_text(utc_now())
    return report


def main():
    os.umask(0o077)
    request_path, job = map(Path, sys.argv[1:])
    start_worker(job)
    result = execute(read_json(request_path), job)
    atomic_json(job / "terminal.json", result)
    return {"PASS": 0, "BLOCKED": 2, "FAIL": 1, "ERROR": 2, "ABORTED": 2}[result["status"]]
