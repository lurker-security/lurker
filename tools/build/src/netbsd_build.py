"""Build a native NetBSD candidate through the shared BSD package pipeline."""

from pathlib import Path
import re

from lurker_lab.build.artifact_file import publish_artifact
from lurker_lab.build.bsd_build import build_bsd
from lurker_lab.common.dependencies import inputs as dependency
from lurker_lab.common.recipes import checkout_scripts
from lurker_lab.common.recipes.netbsd_inputs import observe_inputs
from lurker_lab.common.records import sha256_file


HAMMER2_ARTIFACT = "evidence/b05-hammer2.tgz"


def hammer2_path(version):
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError("Invalid NetBSD HAMMER2 package version")
    return f"netbsd/netbsd-hammer2-{version}.tgz"


def build_netbsd(case, inputs, identity, state):
    if identity.system != 'NetBSD' or identity.host_id != 'netbsd':
        raise ValueError('NetBSD packaging requires its native host')
    candidate = build_bsd(case, inputs, identity, state, observe_inputs)
    path = hammer2_path(dependency("netbsd-hammer2", inputs.source)["version"])
    builder = checkout_scripts(inputs.source) / "backends/build-netbsd-hammer2.py"
    case.command("hammer2-package-exit", [inputs.tools["python"], "-B", str(builder), "--output-dir", str(case.work)],
                 inputs.source, inputs.environment)
    package = case.work / Path(path).name
    if package.is_symlink() or not package.is_file():
        raise ValueError("missing or linked NetBSD HAMMER2 package")
    artifact = publish_artifact(package, case.result_root / HAMMER2_ARTIFACT, sha256_file(package))
    package.unlink()
    case.evidence.append(HAMMER2_ARTIFACT)
    state["hammer2"] = {"path": path, **artifact}
    return candidate
