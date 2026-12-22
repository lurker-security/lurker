"""Independent qualification commands with fixed report verdict exit codes."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

from lurker_lab.common.layout import prepare_layout, qa_base
from lurker_lab.common.records import json_bytes
from lurker_lab.common.inventory import add_site_argument, load_site
from lurker_lab.suites.packages.candidates import publish_candidates
from lurker_lab.suites.planning.development_catalog import DEVELOPMENT_SUITES
from lurker_lab.suites.planning.product_scope import DISABLED_GROUPS, DISABLED_SUITES
from lurker_lab.suites.planning.groups import SELECTIONS
from .coordinator import collect_round, run_pilot, start_round
from .qa_planner import prepare_qa
from lurker_lab.suites.bsd.bsd_case_recovery import HOSTS as BSD_HOSTS, recover_bsd
from lurker_lab.suites.freebsd.freebsd_guardian_recovery import recover_freebsd
from lurker_lab.suites.freebsd.freebsd_shutdown import resume_shutdown, run_shutdown
from lurker_lab.suites.freebsd.freebsd_shutdown_payload import SHUTDOWN_CASES
from lurker_lab.suites.reports.full_report import publish_full_report
from lurker_lab.suites.linux.linux_prompt_recovery import HOSTS as PROMPT_HOSTS, recover_linux
from lurker_lab.suites.linux.linux_reboot_recovery import interrupted_reboot, recover_reboot
from lurker_lab.suites.macos.macos_recovery import recover_macos
from lurker_lab.suites.packages.gentoo_recovery import recover_gentoo
from lurker_lab.suites.reports.publication import replay_snapshot
from lurker_lab.suites.storage.reader_seeds import prepare_reader_seeds
from .snapshots import exit_code


class UsageParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, self.prog + ": " + message + "\n")


def round_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", value):
        raise ValueError("invalid round ID")
    return value


def main(argv=None):
    parser = UsageParser(prog="lurker-test")
    commands = parser.add_subparsers(dest="action", required=True)
    comparison = commands.add_parser("compare", help="replay and compare three complete package rounds offline")
    comparison.add_argument("archives", nargs=3, type=Path, metavar="ROUND_DIRECTORY")
    verify = commands.add_parser("verify-report", help="check one copied host or coordinator report offline")
    verify.add_argument("directory", type=Path)
    report = commands.add_parser("report")
    report.add_argument("--round", required=True)
    report.add_argument("--output-root", type=Path, required=True)
    report.add_argument("--revision", type=int)
    report.add_argument("--host")
    full = commands.add_parser("full-report", help="render every host and case offline, including untested cases")
    full.add_argument("--output-root", type=Path, action="append", default=[],
                      help="test directory containing pilots and rounds (repeatable)")
    full.add_argument("--round", action="append", default=[], help="include only these round IDs (repeatable)")
    full.add_argument("--destination", type=Path,
                      help="private report directory, required for an empty, combined or filtered report")
    candidates = commands.add_parser("candidates", help="read native candidate packages from a verified round")
    candidates.add_argument("--round", required=True)
    candidates.add_argument("--output-root", type=Path, required=True)
    candidates.add_argument("--revision", type=int)
    seeds = commands.add_parser("prepare-reader-seeds", help="verify and cache the sealed native reader inputs")
    add_site_argument(seeds)
    seeds.add_argument("--bundle", type=Path, required=True)
    shutdown = commands.add_parser("freebsd-shutdown", help="run F06 or V10 on the assigned disposable FreeBSD guest")
    shutdown.add_argument("--case", choices=SHUTDOWN_CASES)
    add_site_argument(shutdown)
    shutdown.add_argument("--mountpoint", type=Path)
    shutdown.add_argument("--product-commit")
    shutdown.add_argument("--cli-sha256")
    shutdown.add_argument("--shutdown-reserve", type=int, help="seconds needed by other shutdown services")
    shutdown.add_argument("--resume", metavar="OPERATION_ID", help="observe an original reboot and finish its readback")
    packages = commands.add_parser("all", help="run all installed-product cases against a published build")
    add_site_argument(packages)
    packages.add_argument("--build", metavar="BUILD_ID", required=True)
    scope = packages.add_mutually_exclusive_group()
    scope.add_argument("--suite", choices=("all", "cli"), default="all",
                       help="run all enabled cases or only CLI cases on all hosts")
    scope.add_argument("--selection", type=Path, metavar="CSV",
                       help="run a pilot for the marked cases and hosts in a selection CSV")
    from lurker_lab.suites.campaigns.campaign_catalog import CAMPAIGNS
    campaign = commands.add_parser("campaign", help="run one native campaign on a disposable host")
    add_site_argument(campaign)
    campaign.add_argument("--build", metavar="BUILD_ID", required=True)
    campaign.add_argument("--host", required=True)
    campaign.add_argument("--campaign", choices=CAMPAIGNS, required=True)
    campaign.add_argument("--disposable", action="store_true", required=True)
    pilot = commands.add_parser("pilot", help="run selected cases against a published build")
    add_site_argument(pilot)
    pilot.add_argument("--build", metavar="BUILD_ID", required=True)
    pilot.add_argument("--host", required=True, help="one configured host ID or all")
    enabled = (set(DEVELOPMENT_SUITES) | SELECTIONS | {"all"}) - DISABLED_SUITES - DISABLED_GROUPS
    pilot.add_argument("--suite", action="append", choices=sorted(enabled))
    pilot.add_argument("--case", action="append", dest="case_keys", default=[], help="case ID or full case key")
    abort = commands.add_parser("abort", help="stop this round after each active case and publish a partial report")
    add_site_argument(abort)
    abort.add_argument("--round", required=True)
    collect = commands.add_parser("collect")
    add_site_argument(collect)
    collect.add_argument("--round", required=True)
    collect.add_argument("--no-wait", action="store_true")
    recover = commands.add_parser("recover", help="restore a verified installation or a refused test prompt")
    add_site_argument(recover)
    recover.add_argument("--round", required=True)
    recover.add_argument("--host", choices=("macos", "gentoo", "freebsd", *BSD_HOSTS, *PROMPT_HOSTS), required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "verify-report":
            from .reports.verify_package import verify_package
            sys.stdout.write(json_bytes(verify_package(args.directory)).decode())
            return 0
        if args.action == "compare":
            from lurker_lab.suites.planning.repeats import compare_repeats, read_repeat
            if len({path.resolve() for path in args.archives}) != 3:
                raise ValueError("require three distinct round directories")
            comparison = compare_repeats([read_repeat(path) for path in args.archives])
            sys.stdout.write(json_bytes(comparison).decode())
            verdicts = {row["verdict"] for row in comparison["rounds"]}
            if "FAIL" in verdicts:
                return 1
            return 2 if comparison["differences"] or comparison["incomparable"] or verdicts != {"PASS"} else 0
        if args.action == "full-report":
            path = publish_full_report(args.output_root, args.destination, [round_id(r) for r in args.round])
            print("full_report=" + str(path))
            return 0
        if args.action == "candidates":
            from lurker_lab.suites.reports.publication import revisions
            directory = args.output_root / round_id(args.round)
            available = revisions(directory)
            if not available:
                raise ValueError("round has no published snapshot")
            revision = available[-1] if args.revision is None else args.revision
            path = publish_candidates(directory, revision)
            if path is None:
                print("No reusable native packages in this snapshot", file=sys.stderr)
                return 2
            print("qualification_candidates=" + str(path))
            return 0
        if args.action == "report":
            directory = args.output_root / round_id(args.round)
            result = replay_snapshot(directory, args.revision, args.host or "round")
            sys.stdout.write(json_bytes(result).decode())
            return exit_code(result["verdict"])
        site = (load_site(args.config, package_qa=True) if args.action in {"all", "pilot", "campaign", "abort", "collect", "recover"}
                else load_site(args.config))
        if args.action == "prepare-reader-seeds":
            prepare_layout(site.roots)
            sys.stdout.write(json_bytes(prepare_reader_seeds(args.bundle, site.fixture_cache)).decode())
            return 0
        if args.action == "freebsd-shutdown":
            inputs = (args.mountpoint, args.cli_sha256, args.product_commit, args.shutdown_reserve)
            if args.resume is not None:
                if args.case is not None or any(value is not None for value in inputs):
                    raise ValueError("FreeBSD shutdown resume uses the original inputs. Use --resume with the original site file.")
                result = resume_shutdown(site, args.resume)
            else:
                if any(value is None for value in inputs):
                    raise ValueError("FreeBSD shutdown requires --mountpoint, --cli-sha256, --product-commit and --shutdown-reserve.")
                result = run_shutdown(site, *inputs, case_id=args.case or 'F06')
            sys.stdout.buffer.write(json_bytes(result))
            return exit_code("INCOMPLETE" if result["status"] == "BLOCKED" else result["status"])
        if args.action == "all":
            result = start_round(prepare_qa(site, args.build, suites=(args.suite,), selection=args.selection), site)
        elif args.action == "campaign":
            result = start_round(prepare_qa(site, args.build, pilot=args.host, campaign=args.campaign), site)
        elif args.action == "pilot":
            result = run_pilot(site, args.build, args.host, suites=args.suite or (["all"] if args.case_keys else ["smoke"]), cases=args.case_keys)
        else:
            identifier = round_id(args.round)
            roots = [qa_base(site) / name / identifier for name in ("pilots", "rounds", "campaigns")]
            available = [path for path in roots if path.is_dir() and not path.is_symlink()]
            if len(available) != 1:
                raise ValueError("round archive is missing or ambiguous")
            if args.action == "recover":
                from .packages.interrupted_recovery import recover_interrupted, needs_boot_recovery
                from .retention import release_packages
                if needs_boot_recovery(available[0], args.host):
                    result = recover_interrupted(available[0], site, args.host)
                elif interrupted_reboot(available[0], args.host):
                    result = recover_reboot(available[0], site, args.host)
                elif args.host in PROMPT_HOSTS:
                    result = recover_linux(available[0], site, args.host)
                elif args.host in BSD_HOSTS:
                    result = recover_bsd(available[0], site, args.host)
                else:
                    result = {"macos": recover_macos, "gentoo": recover_gentoo, "freebsd": recover_freebsd}[args.host](available[0], site)
                release_packages(available[0], site)
                sys.stdout.write(json_bytes(result).decode())
                return 0
            if args.action == "abort":
                from .abort import abort_round
                result = abort_round(available[0], site)
            else:
                result = collect_round(available[0], site, wait=not args.no_wait, resume_only=True)
            print("qualification_report=" + str(available[0] / "reports" / str(result["revision"]) / result.get("report", "index.html")), flush=True)
        summary = {name: result[name] for name in ("round", "revision", "verdict", "counts")}
        if result.get("interrupted"):
            summary["interrupted"] = True
        if "functional_verdict" in result:
            summary["functional_verdict"] = result["functional_verdict"]
        sys.stdout.write(json_bytes(summary).decode())
        return exit_code(result["verdict"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error), file=sys.stderr)
        return 64


if __name__ == "__main__":
    raise SystemExit(main())
