#!/usr/bin/env python3
"""Compare the release CryFS code and the open-file rename backport without a mount."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys


BUILDER = Path(__file__).resolve().parents[2] / "src/backends/build-folder-backends.py"
SPEC = importlib.util.spec_from_file_location("folder_builder", BUILDER)
BUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BUILD)

SUITE = "CryFS/FsppOpenFileTest/0"
TESTS = {
    "RenameToOtherDir_Read", "RenameToOtherDir_Write", "RenameToOtherDir_Stat",
    "RenameToOtherDir_Truncate", "RenameToOtherDir_Flush", "RenameToSameDir_Read",
    "RenameToParentDir_Read", "RenameToNestedDir_Read", "RenameToOtherDirTwice_Read",
    "RenameToOtherDirOverwritingExistingFile_Read", "RenameToOtherDir_RemoveOldDir",
    "RenameClosedFile_Reopen", "RenameOpenFile_DestinationAndReopen",
}


def failures(report, exit_code):
    suites = report["testsuites"]
    if len(suites) != 1 or suites[0]["name"] != SUITE:
        raise ValueError("unexpected CryFS test suite")
    cases = suites[0]["testsuite"]
    if (len(cases) != len(TESTS) or {case["name"] for case in cases} != TESTS
            or any(case["status"] != "RUN" or case["result"] != "COMPLETED" for case in cases)):
        raise ValueError("incomplete CryFS rename coverage")
    failed = sorted(case["name"] for case in cases if case.get("failures"))
    if exit_code != int(bool(failed)) or report["failures"] != len(failed):
        raise ValueError("CryFS test exit and report disagree")
    return failed


def run_tests(output):
    report = output / "tests.json"
    env = {key: value for key, value in os.environ.items() if not key.startswith(("GTEST_", "TESTBRIDGE_"))}
    env.update(TMPDIR=str(output), LC_ALL="C")
    # The old-directory test allows ten seconds and then closes the held
    # descriptor to unblock removal. Bound the process as well as the assertion.
    with (output / "tests.log").open("xb") as log:
        result = subprocess.run([output / "cryfs-test", "--gtest_filter=" + SUITE + ".Rename*",
                                 "--gtest_output=json:" + str(report)], cwd=output, env=env,
                                stdout=log, stderr=subprocess.STDOUT, timeout=60)
    return failures(json.loads(report.read_bytes()), result.returncode)


def compare(output, jobs):
    output.mkdir(mode=0o700)
    failed = {}
    for variant in ("baseline", "candidate"):
        root = output / variant
        cache = root / "cache"
        cache.mkdir(mode=0o700, parents=True)
        manifest = BUILD.build("cryfs", cache, root, jobs, rename_variant=variant)
        (root / "cryfs.json").write_text(json.dumps(manifest, indent=2) + "\n")
        failed[variant] = run_tests(root)
        print(json.dumps({"variant": variant, "failed": failed[variant], "output": str(root)}), flush=True)
    if ("RenameToOtherDir_Read" not in failed["baseline"]
            or {"RenameClosedFile_Reopen", "RenameToSameDir_Read"}.intersection(failed["baseline"])):
        raise ValueError("baseline did not isolate the open-file cross-directory failure")
    if failed["candidate"]:
        raise ValueError("withhold the CryFS rename backport. Candidate failures remain")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="new directory below an existing private parent")
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if platform.system() not in BUILD.INPUTS["cryfs"]["rename_qualification"]["targets"]:
        parser.error("requires native FreeBSD or NetBSD")
    if args.jobs < 1 or not os.getuid() or os.getuid() != os.geteuid():
        parser.error("requires a login user and a positive job count")
    try:
        BUILD.use_build_defaults()
        compare(args.output.absolute(), args.jobs)
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"CryFS rename qualification failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
