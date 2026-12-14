"""Independent native release publication and offline Build report replay."""

import argparse
from pathlib import Path
import re
import subprocess
import sys

from lurker_lab.common.collection_lock import collection_lock
from lurker_lab.common.inventory import load_site
from lurker_lab.common.records import atomic_bytes, read_json
from .coordinator import coordinate
from .plan import prepare, read_plan
from .report import exit_code, publish, render


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, f"{self.prog}: {message}\n")


def main(argv=None):
    parser = Parser(prog="lurker-build", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("all", help="build one native release per target")
    build.add_argument("--config", type=Path, required=True)
    build.add_argument("--repo", type=Path, required=True)
    build.add_argument("--commit", required=True)
    build.add_argument("--output", type=Path, required=True)
    retry = commands.add_parser("retry", help="reuse verified packages and build only unfinished targets")
    retry.add_argument("--operation", required=True, help="previous release operation ID")
    retry.add_argument("--config", type=Path, required=True)
    retry.add_argument("--repo", type=Path, required=True)
    retry.add_argument("--commit", required=True)
    retry.add_argument("--output", type=Path, required=True, help="new empty package directory")
    validate = commands.add_parser("validate", help="run source controls only, without a release build")
    validate.add_argument("--config", type=Path, required=True)
    validate.add_argument("--repo", type=Path, required=True)
    validate.add_argument("--commit", required=True)
    validate.set_defaults(output=None)
    resume = commands.add_parser("collect", help="resume an existing operation by ID")
    resume.add_argument("--config", type=Path, required=True)
    resume.add_argument("--operation", required=True)
    audit = commands.add_parser("verify", help="check receipts, replay HTML and verify relocated package bytes offline")
    audit.add_argument("--operation-dir", type=Path, required=True)
    audit.add_argument("--packages", type=Path, required=True)
    replay = commands.add_parser("report", help="render an existing operation offline")
    replay.add_argument("--results", type=Path, required=True)
    args = parser.parse_args(argv)
    code = 64
    try:
        if args.command == "verify":
            from lurker_lab.common.records import json_bytes
            from .verify import verify
            audit = verify(args.operation_dir, args.packages)
            sys.stdout.write(json_bytes(audit).decode())
            return audit["exit"]
        if args.command == "report":
            results = read_json(args.results)
            destination = args.results.with_name("report.html")
            if args.results.name != "results.json":
                raise ValueError("use the operation results.json file")
            atomic_bytes(destination, render(results))
            print(destination)
            return exit_code(results)
        site = load_site(args.config)
        if args.command in {"all", "validate"}:
            root = prepare(site, args.repo, args.commit, args.output)
        else:
            if not re.fullmatch(r"build-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}", args.operation):
                raise ValueError("invalid operation ID")
            root = site.output_root / "builds" / args.operation
            if root.is_symlink() or not root.is_dir():
                raise ValueError("unknown Build operation")
            if args.command == "retry":
                with collection_lock(root):
                    root = prepare(site, args.repo, args.commit, args.output, previous=root)
        print(root.name, flush=True)
        with collection_lock(root):
            plan = read_plan(root)
            code = 2
            records = coordinate(root, plan, site, collecting=args.command == "collect")
            code = publish(root, plan, records)
            print(root / "results.json", root / "report.html", *([plan["output"]] if plan["output"] else []), sep="\n")
            return code
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"lurker-build: {error}", file=sys.stderr)
        return code


if __name__ == "__main__":
    raise SystemExit(main())
