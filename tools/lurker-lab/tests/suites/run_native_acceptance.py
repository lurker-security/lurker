"""Run the fixed package-only acceptance sequence with an installed suite."""

import argparse
from importlib.resources import files
import os
from pathlib import Path
import subprocess
import sys

from lurker_lab.common.inventory import HOST_IDS, load_site
from lurker_lab.common.packages import freeze_packages
from lurker_lab.common.records import atomic_json, json_bytes, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.suites.full_report import full_report
from lurker_lab.suites.publication import replay_snapshot
from lurker_lab.suites.snapshots import exit_code


FIRST = ("debian", "freebsd", "macos")
ORDER = (*FIRST, *(name for name in HOST_IDS if name not in FIRST))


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
    root = private_directory(site.output_root)
    if any(root.iterdir()):
        raise ValueError("native acceptance requires a fresh output root")
    folder = root / "acceptance"
    folder.mkdir(mode=0o700)
    suite = tools_identity()["commit"]
    stamp = sha256_file(config)
    direct = folder / "direct"
    manifest = packages / "manifest.json"
    if not manifest.is_file() or manifest.is_symlink():
        raise ValueError("acceptance needs a portable manifest for the complete rounds")
    manifest_stamp = sha256_file(manifest)
    assignments = freeze_packages(packages, direct)
    atomic_json(folder / "assignments.json", assignments)
    records, codes, rounds = [], [], []

    def execute(action, label, directory, *selection):
        if (sha256_file(config) != stamp or tools_identity()["commit"] != suite
                or sha256_file(manifest) != manifest_stamp):
            raise ValueError("site, manifest or installed suite changed during acceptance")
        group = root / ("pilots" if action == "pilot" else "rounds")
        prior = set(group.iterdir()) if group.exists() else set()
        code = invoke(folder, label, [action, "--config", config, "--packages", directory, *selection])
        archive, = set(group.iterdir()) - prior
        result = replay_snapshot(archive)
        if exit_code(result["verdict"]) != code or result["round"] != archive.name:
            raise ValueError("native command and offline replay disagree")
        observed = read_json(archive / "packages.json")
        hosts = [selection[1]] if action == "pilot" else HOST_IDS
        if set(observed) != set(hosts) or any(
                observed[name].get("sha256") != assignments[name].get("sha256") for name in hosts):
            raise ValueError("native inputs changed during acceptance")
        records.append({key: result[key] for key in ("round", "verdict", "hosts", "counts")})
        codes.append(code)
        if action == "all":
            rounds.append(archive)

    for name in ORDER:
        execute("pilot", name, direct, "--host", name, "--suite", "all", "--case", "S01", "--case", "E01")
    for number in range(1, 4):
        execute("all", f"round-{number}", packages)
    codes.append(invoke(folder, "compare", ["compare", *rounds]))
    page = root / "full-report/index.html"
    if page.read_bytes() != full_report([root], private_logs=True):
        raise ValueError("offline all-host HTML differs from the published report")
    result = {"suite": suite, "runs": records, "comparison": read_json(folder / "compare.log"),
              "report_sha256": sha256_file(page), "exit": 1 if 1 in codes else max(codes)}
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
