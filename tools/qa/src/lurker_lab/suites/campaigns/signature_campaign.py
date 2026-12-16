"""Run the release signature checks locally against supplied package files."""

from hashlib import sha256
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile

from lurker_lab.common.assets import source_path
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import freeze_packages
from lurker_lab.common.records import atomic_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.validation import digest, fields, text
from lurker_lab.common.version import tools_identity
from lurker_lab.suites.bundles import load_json, regular_bytes


STEPS = ("sign", "inventory", "one-artifact", "altered-artifact", "altered-inventory", "original-reverified", "cleanup")
SCRIPT = "_assets/signatures/test-release-signatures.py"


def execute(work, packages, hosts):
    version = tools_identity("qa")
    trace = {"suite_commit": version["commit"], "hosts": hosts, "artifacts": {}, "selected": None, "exit": None}
    missing = [name for name in ("gpg", "gpgv", "gpgconf") if not shutil.which(name)]
    if missing:
        return trace | {"blocked": "Missing commands: " + ", ".join(missing)}
    with tempfile.TemporaryDirectory(dir=work) as folder:
        frozen = Path(folder) / "packages"
        assignments = freeze_packages(packages, frozen, hosts)
        paths = []
        for host, item in assignments.items():
            if "problem" in item:
                return trace | {"blocked": host + ": " + item["problem"]}
            path = frozen / item["path"]
            if path.name in trace["artifacts"] or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", path.name):
                return trace | {"blocked": "Release files require unique, portable names"}
            trace["artifacts"][path.name] = item["sha256"]
            paths.append(path)
        trace["selected"] = paths[0].name
        needed = sum(item["bytes"] for item in assignments.values()) + paths[0].stat().st_size
        available = shutil.disk_usage(work).free
        if available < needed:
            return trace | {"blocked": f"{work} needs {needed} bytes for release copies, {available} available"}
        script = source_path(Path(__file__).resolve().parents[2], SCRIPT)
        command = [sys.executable, "-ISB", script, "--output", work / "checks", "--artifact", paths[0].name, *paths]
        with (work / "command.log").open("xb") as log:
            process = subprocess.run(command, cwd=work, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
        return trace | {"exit": process.returncode}


def run_signatures(output, packages, hosts):
    if len(set(hosts)) < 2 or len(set(hosts)) != len(hosts) or set(hosts) - set(HOST_IDS):
        raise ValueError("select at least two distinct package hosts")
    run = "signatures-" + secrets.token_hex(16)
    work = private_directory(output / "signature-evidence" / run)
    try:
        trace = execute(work, packages, hosts)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        trace = {"error": str(error)}
    atomic_json(work / "trace.json", trace)
    names = [work / "trace.json", work / "command.log", *sorted((work / "checks").glob("*.*"))]
    packet = {"format": "signatures-v1", "files": {str(path.relative_to(work)): sha256_file(path)
                                                 for path in names if path.is_file()}}
    result = observation(output, run, packet)
    atomic_json(output / "supplemental/signatures/coordinator" / (run + ".json"), packet)
    return result


def observation(output, run, packet):
    fields(packet, "format files")
    if packet["format"] != "signatures-v1" or not re.fullmatch(r"signatures-[a-f0-9]{32}", run):
        raise ValueError("invalid signature observation")
    data = {}
    for name, stamp in packet["files"].items():
        raw = regular_bytes(output, f"signature-evidence/{run}/{name}")
        if sha256(raw).hexdigest() != digest(stamp):
            raise ValueError("signature campaign evidence changed")
        data[name] = raw
    trace = load_json(data["trace.json"])
    result = {"report_scope": "Disposable release signer · " + run}
    if "error" in trace:
        return result | {"status": "ERROR", "report_note": text(trace["error"])}
    if "blocked" in trace:
        return result | {"status": "BLOCKED", "report_note": text(trace["blocked"])}
    inventory, selected = trace["artifacts"], trace["selected"]
    if len(inventory) < 2 or selected not in inventory or len(inventory) != len(set(trace["hosts"])):
        raise ValueError("incomplete signature package assignment")
    sums = "".join(f"{digest(stamp)}  {name}\n" for name, stamp in sorted(inventory.items()))
    expected = sha256(sums.encode("ascii")).hexdigest()
    steps, signer = [], None
    for label in STEPS:
        prefix = "checks/" + label
        code = data.get(prefix + ".exit")
        if code is None:
            if trace["exit"] == 0:
                raise ValueError("successful signature campaign lacks step evidence")
            status = "NOT RUN"
        else:
            if label.startswith("altered-"):
                refusal = b"Artifact checksum differs" if label == "altered-artifact" else b"BAD signature"
                valid = code == b"1\n" and refusal in data[prefix + ".stderr"]
            else:
                valid = code == b"0\n"
                if valid and label != "cleanup":
                    record = load_json(data[prefix + ".stdout"])
                    if label == "sign":
                        signer = digest(record["signer"].lower(), git=True).upper()
                    valid = record == {"operation": "sign" if label == "sign" else "verify",
                                       "signer": signer, "checksums_sha256": expected,
                                       "artifacts": {selected: inventory[selected]} if label == "one-artifact" else inventory}
            status = "PASS" if valid else "FAIL"
        steps.append({"name": label, "status": status})
    failed = next((step["name"] for step in steps if step["status"] == "FAIL"), None)
    if failed:
        return result | {"status": "FAIL", "steps": steps, "report_note": "Failed check: " + failed}
    if trace["exit"] != 0:
        return result | {"status": "ERROR", "steps": steps, "report_note": "Signature script stopped before completion"}
    return result | {"status": "PASS", "steps": steps}
