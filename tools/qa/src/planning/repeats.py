"""Compare three closed package rounds without combining their verdicts."""

from hashlib import sha256
from itertools import zip_longest
from pathlib import Path

from lurker_lab.common.assertions import canonical
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes, load_json
from lurker_lab.suites.bundles import regular_bytes
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.reports.publication import evidence_for, replay_snapshot, revisions
from .qa_catalog import assigned_catalog, qa_catalog
from lurker_lab.suites.schema import digest


def first_difference(left, right):
    """Ignore launch metadata, paths and durations. Preserve the assertion prefix."""
    for a, b in zip_longest(left, right):
        if a is None or b is None:
            return (a or b)["id"]
        if any(canonical(a[field]) != canonical(b[field]) for field in ("id", "status", "expected", "observed", "exit")):
            return a["id"]
    return None


def runtime_inputs(host, preflight, assignment):
    """Compare stable execution inputs without conflating SSH names, boot IDs or scratch paths."""
    identity = preflight["identity"]
    platform = {field: identity[field] for field in ("system", "arch", "distribution", "distribution_release", "uid")}
    platform["kernel"] = host["kernel"]
    tools = sorted((tool["name"], tool["version"], tool["sha256"]) for tool in host["tools"])
    settings = {"test_in_home": assignment.get("test_in_home", False),
                "allow_hardware_stress_tests": assignment.get("allow_hardware_stress_tests", False),
                "allow_physical_device_tests": assignment.get("allow_physical_device_tests", False),
                "devices": assignment["devices"], "allow_reboot": assignment.get("allow_reboot", assignment.get("reboot_guest", False)),
                "tool_ready": preflight["tool_ready"], "capabilities": {}}
    for record in preflight["capabilities"]:
        name = record["id"]
        value = {"status": record["status"]}
        if name.startswith("setting."):
            value["settings"] = {key: record["observed"].get(key) for key in record["expected"]}
        settings["capabilities"][name] = value
    return {name: sha256(json_bytes(data)).hexdigest()
            for name, data in (("platform", platform), ("tools", tools), ("settings", settings))}


def command_audit(cases):
    """Count recorded assertion commands. Never infer execution from an empty receipt."""
    missing = checked = 0
    launchers = {"lurker_build.py", "lurker_env.py"}
    findings = []
    for case in cases:
        if case.observation is None:
            missing += 1
            continue
        for step in case.observation["steps"]:
            argv = step["argv"]
            if not argv:
                continue
            checked += 1
            if Path(argv[0]).name == "sudo":
                argv = argv[1:]
                while argv and argv[0] in {"-n", "--"}:
                    argv = argv[1:]
            if not argv:
                continue
            tool = Path(argv[0]).name
            if tool.startswith("python"):
                script = next((arg for arg in argv[1:] if not arg.startswith("-")), "")
                if Path(script).name in launchers:
                    tool = Path(script).name
            if (tool in {"git", "cargo", "rustc", "lurker-build", "lurker-env", "makepkg", "rpmbuild",
                         "pkg_create", "pkgbuild", "productbuild", "dpkg-buildpackage", "debuild"}
                    or tool in launchers
                    or tool == "dpkg-deb" and {"-b", "--build"}.intersection(argv[1:])
                    or tool == "pkg" and argv[1:2] == ["create"]
                    or tool.startswith("python") and argv[1:3] in (["-m", "lurker_lab.build.cli"],
                                                                   ["-m", "lurker_lab.environment.cli"])):
                findings.append({"case": case.key, "step": step["id"], "tool": tool})
    return {"assertion_commands": checked, "absent_receipts": missing, "out_of_scope": findings}


def read_repeat(root):
    root = Path(root)
    frozen = verify_archive(root)
    plan = frozen["plan"]
    if (plan["schema"] != 3 or plan["round"] != root.name or plan["hosts"] != sorted(HOST_IDS)
            or frozen["presentation"]["kind"] != "qualification"):
        raise ValueError("comparison requires complete package rounds on eleven targets")
    inventory = load_json(frozen["files"]["inventory.json"])
    hosts = inventory["hosts"]
    selection = inventory.get("selection", {})
    if selection not in ({}, {"suites": ["cli"]}):
        raise ValueError("comparison requires a complete suite")
    if any("allow_hardware_stress_tests" in entry for entry in hosts.values()):
        rules = inventory.get("exclusions", inventory.get("gnupg_add_recipients"))
        catalog, rows = assigned_catalog(hosts, selection, rules, dispatch=False)
    else:
        # Offline comparison only. Old site keys never grant permission to launch.
        reboot = {name for name, row in hosts.items() if row.get("allow_reboot", row.get("reboot_guest"))}
        legacy = any("allow_disruptive_tests" in row for row in hosts.values())
        permissions = {name: {"allow_reboot": row.get("allow_disruptive_tests", False)}
                       for name, row in hosts.items()} if legacy else None
        catalog, rows = qa_catalog(reboot_hosts=reboot, permissions=permissions, historical=not legacy)
    if (set(inventory["hosts"]) != set(HOST_IDS)
            or catalog != frozen["catalog"] or rows != plan["plan"]):
        raise ValueError("repeat selection differs from the complete QA catalog")
    packages = load_json(frozen["files"]["packages.json"])
    numbers = revisions(root)
    if not numbers:
        raise ValueError("round has no published snapshot")
    for number in numbers:
        result = replay_snapshot(root, number)
    snapshot = load_json(regular_bytes(root, f"reports/{numbers[-1]}/snapshot.json"))
    evidence, bundles = evidence_for(root, frozen, snapshot)
    hosts = {}
    for item in evidence:
        name = item.host
        package = packages[name].get("sha256")
        machine = cleanup = None
        runtime = {}
        if item.inventory is not None:
            bundle = bundles[name]
            path = "evidence/preflight.json"
            if bundle.files[path]["sha256"] != item.inventory["setup_sha256"]:
                raise ValueError("native readiness evidence differs from host inventory")
            preflight = bundle.json(path)
            identity = preflight["identity"]
            runtime = runtime_inputs(item.inventory, preflight, inventory["hosts"][name])
            if identity["host_id"] != name:
                raise ValueError("native identity differs from assignment")
            machine = digest(identity["machine"])
            cleanup = item.inventory["cleanup"]
            assigned = [record["sha256"] for record in item.inventory["packages"]
                        if record["name"] == "assigned-package" and record["kind"] == "package"]
            if assigned != ([package] if package else []):
                raise ValueError("native package differs from the frozen assignment")
        hosts[name] = {"command_audit": command_audit(item.cases), "runtime": runtime, "machine": machine, "package": package, "cleanup": cleanup,
                       "cases": {case.key: case for case in item.cases}}
    return {"round": plan["round"], "revisions": numbers, "verdict": result["verdict"],
            "suite": plan["suite_commit"], "fixtures": plan["fixtures_sha256"],
            "recipes": {row["key"]: row["recipe_sha256"] for row in rows}, "hosts": hosts}


def compare_repeats(runs):
    if len(runs) != 3 or len({run["round"] for run in runs}) != 3:
        raise ValueError("require three distinct rounds")
    report = {"schema": 1, "rounds": [{key: run[key] for key in ("round", "revisions", "verdict")} for run in runs],
              "hosts": {}, "differences": [], "incomparable": []}
    reference = runs[0]
    for name in HOST_IDS:
        inputs = [run["hosts"][name] for run in runs]
        facts = {field: [host[field] for host in inputs] for field in ("package", "machine", "cleanup")}
        for key in ("platform", "tools", "settings"):
            facts[key] = [host["runtime"].get(key) for host in inputs]
        facts["command_audit"] = [host["command_audit"] for host in inputs]
        report["hosts"][name] = facts
        issues = [key for key in ("machine", "package") if not all(facts[key]) or len(set(facts[key])) != 1]
        if any(audit["out_of_scope"] or audit["absent_receipts"] for audit in facts["command_audit"]):
            issues.append("command_audit")
        if all(facts["machine"]):
            issues.extend(key for key in ("platform", "tools", "settings")
                          if not all(facts[key]) or len(set(facts[key])) != 1)
        issues.extend(key for key in ("suite", "fixtures") if any(run[key] != reference[key] for run in runs))
        if issues:
            report["incomparable"].append({"host": name, "inputs": issues})
            if issues != ["command_audit"]:
                continue
        if len(set(facts["cleanup"])) != 1:
            report["differences"].append({"host": name, "cleanup": facts["cleanup"]})
        for key in sorted(set.union(*(set(host["cases"]) for host in inputs))):
            if any(key not in host["cases"] or run["recipes"].get(key) != reference["recipes"].get(key)
                   for run, host in zip(runs, inputs, strict=True)):
                report["incomparable"].append({"key": key, "inputs": ["recipe"]})
                continue
            cases = [host["cases"][key] for host in inputs]
            values = [(case.status, case.reason, case.detail, (case.observation or {}).get("cleanup")) for case in cases]
            steps = [(case.observation or {}).get("steps", []) for case in cases]
            different = [first_difference(steps[0], other) for other in steps[1:]]
            if len(set(values)) != 1 or any(different):
                report["differences"].append({"key": key, "outcomes": values,
                                              "first_difference_from_initial": different})
    return report
