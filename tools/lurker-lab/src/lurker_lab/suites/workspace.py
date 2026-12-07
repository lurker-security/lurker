"""Native B01 and B02 adapters for a frozen, detached product checkout."""

from dataclasses import dataclass
import os
from pathlib import Path
import re

from lurker_lab.common.records import sha256_file
from . import cargo_observations


@dataclass(frozen=True)
class BuildInputs:
    source: Path
    product: dict
    tools: dict
    environment: dict
    jobs: int


def source_clean(case, inputs):
    if os.geteuid() == 0:
        case.block("setup", {"capability": "login-user-build", "observed_uid": 0})
    target = inputs.environment.get("CARGO_TARGET_DIR")
    if not target or Path(target).resolve().is_relative_to(inputs.source.resolve()):
        case.block("setup", {"capability": "isolated-cargo-target", "path": target})
    if inputs.source.is_symlink() or not (inputs.source / ".git").is_dir() or (inputs.source / ".git").is_symlink():
        case.add_evidence("source-layout", {"source": str(inputs.source), "independent_checkout": False})
        case.check("source-clean", False)
    values, operations = {}, []
    successful = True
    for label, arguments, expected_exit in (("commit", ["rev-parse", "--verify", "HEAD"], 0),
                                           ("tree", ["rev-parse", "HEAD^{tree}"], 0),
                                           ("head_ref", ["symbolic-ref", "--quiet", "HEAD"], 1),
                                           ("dirty", ["status", "--porcelain", "--untracked-files=all"], 0)):
        result = case.operation("source-" + label.replace("_", "-"), [inputs.tools["git"], "--no-optional-locks", "-C", str(inputs.source), *arguments],
                                inputs.source, inputs.environment, timeout_seconds=30)
        operations.append(result)
        values[label] = Path(result["log"]).read_text().strip()
        if result["status"] != "completed" or result["exit"] != expected_exit:
            successful = False
            break
    valid = (successful and len(operations) == 4
             and values == {"commit": inputs.product["commit"], "tree": inputs.product["tree"], "head_ref": "", "dirty": ""})
    case.add_evidence("source-identity", {"expected_commit": inputs.product["commit"], "expected_tree": inputs.product["tree"], "observed": values})
    last = operations[-1]
    case.check("source-clean", valid, argv=last["argv"], exit_value=last["exit"],
               duration_ms=sum(result["duration_ms"] for result in operations), log=last["published_log"])


def cargo_argv(inputs, action):
    return [inputs.tools["cargo"], action, "--locked", "--workspace", "--message-format=json-render-diagnostics",
            "--color", "never", "--jobs", str(inputs.jobs)]


def workspace_check(case, inputs):
    source_clean(case, inputs)

    def compiler_target(result):
        data = Path(result["log"]).read_text()
        case.add_evidence("compiler", {"path": inputs.tools["rustc"], "sha256": sha256_file(inputs.tools["rustc"]),
                                       "version_output": data, "exit": result["exit"]})
        targets = re.findall(r"^host: (\S+)$", data, re.M)
        return targets[0] if result["exit"] == 0 and len(targets) == 1 else None

    case.command("compiler-target", [inputs.tools["rustc"], "-vV"], inputs.source, inputs.environment, observe=compiler_target)
    observed = {}

    def collect(result):
        observed.update(cargo_observations.artifacts(Path(result["log"]).read_bytes(), inputs.source))
        case.add_evidence("cargo-artifacts", observed)

    case.command("cargo-check-exit", cargo_argv(inputs, "check"), inputs.source, inputs.environment, collect=collect)
    case.check("compiler-artifacts-complete", observed["complete"])
    case.check("workspace-members", observed["members"])
    lock = sha256_file(inputs.source / "Cargo.lock")
    case.add_evidence("cargo-lockfile", {"path": str(inputs.source / "Cargo.lock"), "sha256": lock})
    case.check("lockfile-preserved", lock == case.recipe["parameters"]["lockfile_sha256"])


def workspace_tests(case, inputs):
    source_clean(case, inputs)
    observed = {}

    def collect(result):
        observed.update(cargo_observations.tests(Path(result["log"]).read_bytes(), inputs.source))
        case.add_evidence("cargo-test-programs", observed)

    case.command("cargo-test-exit", cargo_argv(inputs, "test"), inputs.source, inputs.environment, collect=collect)
    case.check("test-count", observed["executed"])
    case.check("test-records-complete", observed["complete"])
    case.check("test-failure-count", observed["failed"])
