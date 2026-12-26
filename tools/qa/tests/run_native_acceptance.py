#!/usr/bin/env python3
"""Run package-only acceptance with the QA launcher from this checkout."""

import argparse
import os
from pathlib import Path
import subprocess
import sys

QA = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(QA.parent / "common/src"))

from lurker_lab.common.layout import prepare_layout, qa_base
from lurker_lab.common.inventory import HOST_IDS, add_site_argument, load_site
from lurker_lab.common.packages import read_release, release_path
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.suites.reports.verify_package import verify_package
from lurker_lab.suites.planning.repeats import read_repeat
from lurker_lab.suites.snapshots import exit_code


def invoke(folder, label, args):
    argv = [str(QA / "lurker_test.py"), *map(str, args)]
    with (folder / (label + ".log")).open("xb") as log, (folder / (label + ".err")).open("xb") as err:
        code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=err).returncode
    atomic_json(folder / (label + ".json"), {"argv": argv, "exit": code})
    if code not in (0, 1, 2):
        raise ValueError(f"{label} did not return a qualification verdict, exit {code}")
    return code


def run(config, build):
    suite = tools_identity("qa")["commit"]
    site = load_site(config, package_qa=True)
    prepare_layout(site.roots)
    root = private_directory(qa_base(site))
    if any(root.iterdir()):
        raise ValueError("native acceptance requires a fresh output root")
    folder = root / "acceptance"
    folder.mkdir(mode=0o700)
    assignments, _ = read_release(release_path(site.roots["package_root"], build), HOST_IDS)
    atomic_json(folder / "assignments.json", assignments)
    code = invoke(folder, "round", ["all", "--config", config, "--build", build])
    archive, = (root / "rounds").iterdir()
    run = read_repeat(archive)
    if run["suite"] != suite or exit_code(run["verdict"]) != code:
        raise ValueError("native command and offline replay disagree")
    audits = {}
    for name in HOST_IDS:
        host = run["hosts"][name]
        if host["package"] != assignments[name].get("sha256"):
            raise ValueError("native inputs changed during acceptance")
        audits[name] = host["command_audit"]
        if code == 0 and (audits[name]["out_of_scope"] or audits[name]["absent_receipts"]):
            code = 2
    package = archive / "reports" / str(run["revisions"][-1]) / "report"
    verified = verify_package(package)
    if (verified["scope"] != "round" or verified["round"] != run["round"]
            or verified["verdict"] != run["verdict"]):
        raise ValueError("The verified package differs from the replayed round.")
    page = package / "index.html"
    result = {"suite": suite, "round": run["round"], "verdict": run["verdict"], "command_audit": audits,
              "report_sha256": sha256_file(page), "exit": code}
    atomic_json(folder / "result.json", result)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    add_site_argument(parser)
    parser.add_argument("--build", required=True)
    args = parser.parse_args()
    result = run(args.config, args.build)
    sys.stdout.buffer.write(json_bytes(result))
    raise SystemExit(result["exit"])
