"""Run the fixed package-only acceptance sequence with an installed suite."""

import argparse
from importlib.resources import files
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from lurker_lab.common.layout import prepare_layout, qa_base
from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.packages import freeze_packages
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.suites.reports.full_report import full_report
from lurker_lab.suites.planning.repeats import read_repeat
from lurker_lab.suites.snapshots import exit_code


def invoke(folder, label, args):
    argv = [str(Path(sys.executable).with_name("lurker-test")), *map(str, args)]
    with (folder / (label + ".log")).open("xb") as log, (folder / (label + ".err")).open("xb") as err:
        code = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=log, stderr=err).returncode
    atomic_json(folder / (label + ".json"), {"argv": argv, "exit": code})
    if code not in (0, 1, 2):
        raise ValueError(f"{label} did not return a qualification verdict, exit {code}")
    return code


def run(config, packages):
    if not files("lurker_lab").joinpath("_build.json").is_file():
        raise ValueError("use the installed wheel outside the checkout")
    site = load_site(config, package_qa=True)
    prepare_layout(site.roots)
    root = private_directory(qa_base(site))
    if any(root.iterdir()):
        raise ValueError("native acceptance requires a fresh output root")
    folder = root / "acceptance"
    folder.mkdir(mode=0o700)
    suite = tools_identity()["commit"]
    direct = folder / "direct"
    assignments = freeze_packages(packages, direct)
    atomic_json(folder / "assignments.json", assignments)
    # Check file-only discovery locally. It must not trigger another native run.
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        plain = freeze_packages(direct, Path(tmp) / "files")
        if any(plain[name].get("sha256") != assignments[name].get("sha256") for name in HOST_IDS):
            raise ValueError("direct package selection differs from supplied packages")
    code = invoke(folder, "round", ["all", "--config", config, "--packages", packages])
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
    page = root / "full-report/index.html"
    if page.read_bytes() != full_report([root], private_logs=True):
        raise ValueError("offline all-host HTML differs from the published report")
    result = {"suite": suite, "round": run["round"], "verdict": run["verdict"], "command_audit": audits,
              "report_sha256": sha256_file(page), "exit": code}
    atomic_json(folder / "result.json", result)
    return result


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--packages", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.config, args.packages)
    sys.stdout.buffer.write(json_bytes(result))
    raise SystemExit(result["exit"])
