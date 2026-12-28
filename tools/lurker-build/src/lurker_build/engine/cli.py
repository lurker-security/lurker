"""Lurker Build manages native builds over SSH. Open the command center with tui or web."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import signal
import subprocess
import sys

from lurker_build.common.transport.collection_lock import collection_lock
from lurker_build.common import console
from lurker_build.common.inventory import add_site_argument, load_site
from lurker_build.common.records import atomic_bytes, read_json
from .coordinator import coordinate
from .dispatch import notice
from .retention import prune_builds
from lurker_build.common.retention import attempt
from .plan import DEFAULT_OUTPUT, prepare, read_plan
from .report import exit_code, publish, render


class Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, f"{self.prog}: {message}\n")


def main(argv=None):
    parser = Parser(prog=sys.argv[0], description=__doc__,
                    epilog="Use start to detach, jobs to find job IDs and logs --follow JOB to watch one host. "
                           "Each release has 45 minutes from dispatch. Foreground exit codes are 0 for success, "
                           "1 for a failed build or check, 2 for incomplete work and 64 for invalid input.")
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("all", help="build one native release per target")
    retry = commands.add_parser("retry", help="reuse verified packages and build only unfinished targets",
                                description="Collect the previous release first. Keep its packages and records "
                                            "in place. Use the same package version.")
    retry.add_argument("--operation", required=True, help="previous release operation ID")
    validate = commands.add_parser("validate", help="run source controls only, without a release build")
    validate.set_defaults(output=None)
    resume = commands.add_parser("collect", help="recover results without launching a new release",
                                 description="Use the original destination. Allow up to five minutes per "
                                             "target to retrieve completed releases.")
    resume.add_argument("--operation", required=True, help="operation ID printed before dispatch")
    for command in (build, validate):
        command.add_argument("--host", action="append", help="target ID, repeat to select several (default: all configured)")
    for command in (build, retry, validate, resume):
        add_site_argument(command)
    for command in (build, retry, validate):
        command.add_argument("--repo", type=Path, required=True, help="local Lurker Git repository")
        command.add_argument("--commit", required=True, help="Git revision to freeze without local edits")
    for command in (build, retry):
        command.add_argument("--output", type=Path, default=DEFAULT_OUTPUT,
                             help="new or empty package directory (default package_root/<build-id>)")
    audit = commands.add_parser("verify", help="check receipts, replay HTML and verify relocated package bytes offline")
    audit.add_argument("--operation-dir", type=Path, required=True)
    audit.add_argument("--packages", type=Path, required=True)
    replay = commands.add_parser("report", help="render an existing operation offline")
    replay.add_argument("--results", type=Path, required=True)
    from ..center.cli import add_commands
    add_commands(commands)
    args = parser.parse_args(argv)
    code = 64
    try:
        if hasattr(args, "handle"):
            return args.handle(args)
        if args.command == "verify":
            from lurker_build.common.records import json_bytes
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
        from ..center.history import operation_root
        from ..center.hosts import site_lock
        from ..center.service import check_available

        with ExitStack() as ownership:
            with site_lock(args.config):
                site = load_site(args.config)
                if args.command in {"all", "validate"}:
                    selected = site.select(args.host)
                    check_available(site, selected.hosts)
                    root = prepare(selected, args.repo, args.commit, args.output)
                else:
                    root = operation_root(site, args.operation)
                    if args.command == "retry":
                        # The history reader uses the collector lock to recognize live work.
                        # Check before taking it ourselves, including for pre-dashboard releases.
                        original = site.select(read_plan(root)["hosts"])
                        check_available(site, original.hosts, reuse_from=root.name)
                        with collection_lock(root):
                            root = prepare(original, args.repo, args.commit, args.output, previous=root)
                ownership.enter_context(collection_lock(root))
            code = 2
            return execute(root, site, args.command)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        print(f"{parser.prog}: {console.clean(error)}", file=sys.stderr)
        return code


def execute(root, site, command):
    """Run under the caller's exclusive collection lock, foreground or detached."""
    previous = None
    try:
        def terminated(signum, frame):
            # Keep the signal exit status even if the console has gone away.
            signal.signal(signum, signal.SIG_DFL)
            try:
                os.write(2, f"SIGTERM received. Use collect --operation {root.name} with the same config.\n".encode())
            finally:
                signal.raise_signal(signum)

        print(root.name, flush=True)
        previous = signal.signal(signal.SIGTERM, terminated)
        plan = read_plan(root)
        selected = site.select(plan["hosts"])
        with console.operation(root, "Build", list(selected.hosts)) as output:
            output.note("INFO", f"{command} · process {os.getpid()} · {root.name}")
            records = coordinate(root, plan, site, collecting=command == "collect")
            code = publish(root, plan, records)
            published = read_json(root / "results.json")
            for name, record in published["hosts"].items():
                output.record(name, record)
            if not plan.get("controls"):
                attempt(prune_builds, site, root)
            output.note("INFO", "Results " + str(root / "results.json") + "\nReport  " + str(root / "report.html") +
                        ("\nPackages " + plan["output"] if plan["output"] else ""))
            output.finish()
            return code
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)


if __name__ == "__main__":
    raise SystemExit(main())
