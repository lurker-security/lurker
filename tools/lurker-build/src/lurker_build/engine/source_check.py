"""Verify the exact detached source before any native build operation."""

import os
from pathlib import Path

from lurker_build.common.records import read_json
from lurker_build.engine.stage import Stage
from lurker_build.common.recipes.native_inputs import NativeInputs as BuildInputs


def source_clean(case, inputs):
    if os.geteuid() == 0:
        case.block("setup", {"capability": "login-user-build", "observed_uid": 0})
    target = inputs.environment.get("CARGO_TARGET_DIR")
    if not target or Path(target).resolve().is_relative_to(inputs.source.resolve()):
        case.block("setup", {"capability": "isolated-cargo-target", "path": target})
    if inputs.source.is_symlink() or not (inputs.source / ".git").is_dir() or (inputs.source / ".git").is_symlink():
        case.add_evidence("source-layout", {"source": str(inputs.source), "independent_checkout": False})
        case.check("source-clean", False)
    if isinstance(case, Stage) and case.prefix == "b04":
        # The worker verified the checkout immediately before B04. Recheck after compilation in B05.
        observed = read_json(case.result_root.parent / "checkout.json")
        detached = (inputs.source / ".git/HEAD").read_text().strip() == inputs.product["commit"]
        case.add_evidence("source-identity", observed)
        case.check("source-clean", detached and not observed["dirty"] and observed["path"] == str(inputs.source)
                   and all(observed[key] == inputs.product[key] for key in ("commit", "tree")))
        return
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
