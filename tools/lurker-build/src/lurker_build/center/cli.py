"""Command-center subcommands. Keep coordinator-only imports off the worker."""

import argparse
import json
import sys
from pathlib import Path

from ..common.inventory import HOST_IDS, add_site_argument
from . import hosts
from .service import REPOSITORY, CommandCenter


def add_commands(commands):
    terminal = commands.add_parser("tui", help="open the terminal command center")
    add_repo(terminal)
    add_site_argument(terminal)
    terminal.set_defaults(handle=tui_command)

    web = commands.add_parser("web", help="open a loopback command center with a private session link")
    add_repo(web)
    add_site_argument(web)
    web.add_argument("--port", type=int, default=0, help="local port (default: choose an available port)")
    web.set_defaults(handle=web_command)

    start = commands.add_parser("start", help="start a detached build or validation")
    add_repo(start)
    start.add_argument(
        "--host", action="append", choices=HOST_IDS, help="repeat to select several (default: all)"
    )
    start.add_argument("--commit", default="HEAD", help="Git revision to freeze (default: HEAD)")
    start.add_argument("--validate", action="store_true", help="run source checks only")

    jobs = commands.add_parser("jobs", help="show active and retained jobs and their IDs")
    jobs.add_argument("--host", choices=HOST_IDS)
    jobs.add_argument("--json", action="store_true")
    logs = commands.add_parser("logs", help="read a job's latest log page")
    logs.add_argument("--file", default="host.log", help="read a named stage log")
    mode = logs.add_mutually_exclusive_group()
    mode.add_argument("-f", "--follow", action="store_true", help="follow host.log while this job runs")
    mode.add_argument("--list", action="store_true", help="show available logs")
    mode.add_argument("--before", type=int, help="read the page ending at this byte offset")
    for command in (start, jobs, logs):
        add_site_argument(command)
        command.set_defaults(handle=job_command)
    job_id(logs)
    for action, help_text in (
        ("pause", "pause a queued or running job"),
        ("resume", "resume a paused job"),
        ("abort", "abort one job and collect its result"),
        ("retry-job", "rebuild only one unsuccessful job at its original commit"),
    ):
        command = commands.add_parser(action, help=help_text)
        add_site_argument(command)
        job_id(command)
        if action == "retry-job":
            add_repo(command)
        command.set_defaults(handle=job_command)

    parser = commands.add_parser("hosts", help="list or manage SSH targets")
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("list", "add", "edit", "remove"):
        command = actions.add_parser(action)
        command.set_defaults(handle=host_command)
        add_site_argument(command)
        if action != "list":
            command.add_argument("host", choices=HOST_IDS)
        if action in ("add", "edit"):
            command.add_argument("--ssh", required=action == "add", help="OpenSSH alias or user@host")
            command.add_argument("--output-root", help="remote workspace path")
            command.add_argument("--build-jobs", type=int, help="compiler parallelism")
            port = command.add_mutually_exclusive_group()
            port.add_argument("--port", type=int, default=argparse.SUPPRESS, help="SSH port override")
            if action == "edit":
                port.add_argument(
                    "--default-port",
                    dest="port",
                    action="store_const",
                    const=None,
                    default=argparse.SUPPRESS,
                    help="use the OpenSSH configuration again",
                )


def host_command(args):
    if args.action == "list":
        site = hosts.inventory(args.config)
    else:
        fields = {
            k: v
            for k, v in vars(args).items()
            if k == "port" or (k in {"ssh", "output_root", "build_jobs"} and v is not None)
        }
        site = CommandCenter(args.config).edit(args.action, args.host, fields)
    print(json.dumps([hosts.describe(host) for host in site.hosts.values()], indent=2))
    return 0


def add_repo(command):
    command.add_argument(
        "--repo", type=Path, default=REPOSITORY, help="local Git repository (default: this checkout)"
    )


def job_id(command):
    command.add_argument("job", metavar="JOB", help="operation:target ID shown by jobs")


def job_command(args):
    center = CommandCenter(args.config, getattr(args, "repo", REPOSITORY))
    if args.command == "start":
        print(center.start(args.host, args.commit, "validate" if args.validate else "build"))
    elif args.command == "jobs":
        snapshot = center.snapshot()
        for warning in snapshot["warnings"]:
            print(warning, file=sys.stderr)
        jobs = [job for job in snapshot["jobs"] if not args.host or job["host"] == args.host]
        if args.json:
            print(json.dumps(jobs, indent=2))
        elif not jobs:
            print("No jobs yet.")
        else:
            for job in jobs:
                count = f" {job['current']}/{job['total']}" if job["total"] else ""
                detail = job["problem"] or job["detail"]
                print(f"{job['id']}  {job['kind']} {job['commit'][:10]}  {job['status']}{count}  {detail}")
    elif args.command == "logs":
        if args.follow and args.file != "host.log":
            raise ValueError("Only host.log has live updates")
        pages = center.follow(args.job) if args.follow else [center.logs(args.job, args.file, args.before)]
        try:
            for index, page in enumerate(pages):
                if args.list:
                    print("\n".join(page["files"]))
                    break
                if not index and page["start"]:
                    print(f"Earlier output available with --before {page['start']}", file=sys.stderr)
                print(page["text"], end="", flush=True)
        except KeyboardInterrupt:
            return 130
    else:
        print(center.action(args.job, "retry" if args.command == "retry-job" else args.command))
    return 0


def web_command(args):
    from .web import serve

    return serve(CommandCenter(args.config, args.repo), args.port)


def tui_command(args):
    try:
        from ..tui.app import BuildApp
    except ImportError as error:
        raise ValueError("Install terminal dependencies with uv sync --project tools/lurker-build") from error
    BuildApp(CommandCenter(args.config, args.repo)).run()
    return 0
