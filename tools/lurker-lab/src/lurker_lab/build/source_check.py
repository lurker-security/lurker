"""Verify the exact detached source before any native build operation."""

from dataclasses import dataclass
import os
from pathlib import Path


@dataclass(frozen=True)
class BuildInputs:
    source: Path
    product: dict
    tools: dict
    environment: dict
    jobs: int
    tools_archive: Path | None = None
    tools_sha256: str | None = None
    native_providers: dict | None = None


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
