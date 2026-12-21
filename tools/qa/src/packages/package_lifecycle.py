"""Shared package observations, ordered cycle assertions and declared restoration."""

from pathlib import Path

from lurker_lab.suites.bundles import load_json
from lurker_lab.suites.cases import CaseFailed


def decode_operation(case, label, result):
    try:
        value = load_json(Path(result["log"]).read_bytes())
        if not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1:
            raise ValueError("native transaction observation is not a schema-one record")
    except (OSError, ValueError):
        value = {"schema": 1, "valid": False, "error": "native transaction did not publish a valid observation"}
    case.add_evidence(label + "-observation", value)
    if isinstance(value.get("native_log"), str):
        case.add_log(label + "-native", value["native_log"].encode("utf-8"))
    return value


def check_command(case, identifier, result, code):
    if identifier == "candidate-install-exit" and case.recipe.get("operation") == "admit-product":
        identifier, code = "candidate-ready", type(code) is int and code == 0
    case.check(identifier, code, argv=result["argv"], exit_value=result["exit"], duration_ms=result["duration_ms"],
               log=result["published_log"], failure_reason="timeout" if result["status"] == "timeout" else "assertion")


def retain_uncertain(case, observation, transaction, action, *, valid):
    if observation.get("timed_out") is True and isinstance(observation.get("retained"), dict):
        case.retained.append({"kind": "process", **observation["retained"], "reason": "timeout"})
    elif observation.get("uncertain") is True or not valid:
        case.retained.append({"kind": "native-package-state", "transaction": transaction, "action": action, "reason": "protocol"})
    if case.retained:
        case.cleanup = "unknown"


def restore_package(case, inputs, identity, state, native_action):
    if state["package_transaction"]["restored"]:
        return True
    if case.retained or any(state.get(name, []) for name in ("retained", "resources", "pending_cleanup")):
        case.cleanup = "unknown"
        case.add_evidence("restoration-retained", {"reason": "live process or resource ownership requires reconciliation"})
        return False
    result, restored, code = native_action(case, inputs, identity, state, "restore", cleanup=True)
    clean = code == 0 and restored.get("initial_restored") is True and not result["retained"]
    state["package_transaction"]["restored"] = clean
    case.cleanup = "clean" if clean else "unknown"
    return clean


def check_closed(case, inputs, identity, state, native_action):
    candidate = state["candidate"]
    case.artifact_sha256 = candidate["sha256"]
    case.cleanup = "unknown"
    result, probe, _ = native_action(case, inputs, identity, state, "probe")
    ledger = {name: state.get(name, []) for name in ("retained", "resources", "pending_cleanup")}
    case.add_evidence("live-resource-ledger", ledger)
    closed = (result["exit"] == 0 and probe.get("transaction") == state["package_transaction"]["id"]
              and probe.get("action") == "probe" and probe.get("candidate_processes") == [] and all(value == [] for value in ledger.values()))
    case.check("all-live-resources-closed", closed, argv=result["argv"], exit_value=result["exit"],
               duration_ms=result["duration_ms"], log=result["published_log"])


def cycle_package(case, inputs, identity, state, native_action):
    """Support offline controls for old archives only."""
    if case.plan["schema"] == 3:
        raise ValueError("Product tests cannot cycle packages")
    check_closed(case, inputs, identity, state, native_action)
    case.cleanup = "unknown"
    try:
        result, removed, code = native_action(case, inputs, identity, state, "remove")
        check_command(case, "candidate-remove-exit", result, code)
        case.check("owned-package-files-absent", removed.get("initial_restored") is True)
        result, reinstalled, code = native_action(case, inputs, identity, state, "reinstall")
        check_command(case, "candidate-reinstall-exit", result, code)
        files = reinstalled.get("files", {})
        case.check("reinstalled-bytes-match", files.get("bytes_match") is True and files.get("admin_owned") is True)
    except CaseFailed:
        restore_package(case, inputs, identity, state, native_action)
        raise
    case.check("initial-installation-restored", restore_package(case, inputs, identity, state, native_action))
