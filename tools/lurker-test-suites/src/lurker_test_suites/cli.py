"""Scriptable command center operations for the existing Lurker Test Suites CLI."""

import argparse
import json
from pathlib import Path

from lurker_lab.common.inventory import HOST_IDS, add_site_argument


def add_build_arguments(parser):
    parser.add_argument("--build", metavar="BUILD_ID", help="published build for hosts without a file")
    parser.add_argument(
        "--build-file",
        action="append",
        default=[],
        metavar="HOST=PATH",
        help="choose a local native package for one host, repeat for other hosts (creates a pilot)",
    )


def build_files(args):
    files = {}
    for option in args.build_file:
        name, _, path = option.partition("=")
        if not name or not path or name in files:
            raise ValueError("Use --build-file HOST=PATH once per host.")
        files[name] = Path(path).expanduser().absolute()
    if not files and args.build is None:
        raise ValueError("Choose --build BUILD_ID or --build-file HOST=PATH.")
    return files


def add_commands(commands):
    def command(name, help_text):
        parser = commands.add_parser(name, help=help_text, description=help_text)
        add_site_argument(parser)
        parser.set_defaults(center=True)
        return parser

    init = command("init", "create an empty private inventory without overwriting a site")
    init.add_argument(
        "--output-root", required=True, type=Path, help="coordinator workspace containing packages/"
    )
    init.add_argument("--parallel-hosts", type=int, default=11)

    tui = command("tui", "open the terminal command center")
    tui.add_argument("--theme", help="initial palette, for example solarized-light")

    web = command("web", "start the local browser command center")
    web.add_argument(
        "--port", type=int, default=8765, help="loopback port (default 8765, use 0 for automatic)"
    )

    host = command("hosts", "list, add, edit or remove SSH hosts")
    host.add_argument("operation", choices=["list", "add", "edit", "remove"], nargs="?", default="list")
    host.add_argument("name", nargs="?", help="a short unique host ID")
    host.add_argument("--target", choices=HOST_IDS, help="package target if different from the host ID")
    host.add_argument("--ssh", help="existing OpenSSH alias or user@host")
    host.add_argument("--output-root", help="dedicated workspace on the SSH host")
    host.add_argument("--test-in-home", action=argparse.BooleanOptionalAction, default=None)

    command("campaigns", "list available campaigns and their test groups")
    command("builds", "list published build IDs and their native targets")
    matrix = command("matrix", "list exact case variants, eligible hosts and exclusions")
    matrix.add_argument("--campaign", default="default")

    run = command("run", "submit a detached campaign, single case, or host-by-case matrix")
    add_build_arguments(run)
    run.add_argument("--campaign", default="default")
    run.add_argument(
        "--host",
        action="append",
        help="repeat to pick hosts, defaults to all with --build or only hosts with files",
    )
    scope = run.add_mutually_exclusive_group()
    scope.add_argument("--case", action="append", help="repeat a procedure ID or exact variant for each host")
    scope.add_argument(
        "--cell",
        action="append",
        metavar="HOST/CASE",
        help="repeat to select an exact host and case ID or variant per cell",
    )

    command("jobs", "list all current and previous host jobs")
    job = command("job", "inspect host progress, logs, case results and available actions")
    job.add_argument("job_id")
    output = job.add_mutually_exclusive_group()
    output.add_argument("--log", action="store_true", help="print the host's live coordinator log")
    output.add_argument("--case-log", metavar="KEY", help="print the retained report log for a full case key")

    for action, help_text in (
        ("pause", "pause one host at the next safe case boundary"),
        ("resume", "continue a paused job"),
        ("retry", "submit just this host's original selection against the same build"),
    ):
        command(action, help_text).add_argument("job_id")


def add_job_option(parser):
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--round", help="original coordinator archive ID")
    target.add_argument("--job", dest="job_id", help="command center job ID")


def dispatch(center, args):
    files = build_files(args)
    overview = center.overview()
    names = args.host
    if names is None and args.build is None:
        names = list(files)
    elif names is None or names == ["all"]:
        names = [host["id"] for host in overview["hosts"]]
    matrix = None
    if args.cell:
        matrix = {}
        for cell in args.cell:
            host, _, variant = cell.partition("/")
            if not host or not variant:
                raise ValueError("Use --cell HOST/CASE.")
            matrix.setdefault(host, []).append(variant)
        if args.host is None:
            names = list(matrix)
    elif args.case:
        matrix = dict.fromkeys(names, args.case)
    return center.submit(args.build, args.campaign, names, matrix, overview["revision"], build_files=files)


def execute(args):
    from .center import Center
    from .site import initialize

    action = args.action
    center = Center(args.config)
    if action == "init":
        site = initialize(args.config, args.output_root.expanduser(), args.parallel_hosts)
        data = {"config": str(site.path), "output_root": str(site.output_root)}
    elif action == "tui":
        from .tui.app import THEMES, Console

        if args.theme and args.theme not in THEMES:
            raise ValueError("Available themes include " + ", ".join(THEMES))
        Console(center, args.theme).run()
        return 0
    elif action == "web":
        from .web import serve

        serve(center, args.port)
        return 0
    elif action == "hosts":
        fields = {
            key: getattr(args, key)
            for key in ("ssh", "output_root", "target", "test_in_home")
            if getattr(args, key) is not None
        }
        if args.operation == "list":
            if fields or args.name:
                raise ValueError("Listing hosts takes no host or fields.")
            data = center.overview()["hosts"]
        else:
            data = center.update_host(args.operation, args.name, fields)
    elif action == "run":
        data = dispatch(center, args)
    elif action == "matrix":
        data = center.matrix(args.campaign)
    elif action in ("campaigns", "builds", "jobs"):
        data = center.overview()[action]
    elif action == "job":
        if args.case_log is not None:
            print(center.case_log(args.job_id, args.case_log), end="")
            return 0
        data = center.detail(args.job_id)
        if args.log:
            for line in data["log"]:
                print(line)
            return 0
    else:
        if action == "collect" and args.no_wait:
            raise ValueError("Collecting a job always restarts the original detached coordinator.")
        data = center.control(args.job_id, action)
    print(json.dumps(data, indent=2))
    return 0
