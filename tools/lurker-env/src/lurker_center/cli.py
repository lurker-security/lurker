"""Command center operations available without a web or terminal UI."""

import json
import time
from pathlib import Path

from lurker_env.common.inventory import HOST_IDS, add_site_argument

from .checks import describe_issues
from .details import job_details
from .jobs import DEFAULT_REPO, KINDS, Center
from .workspace import EDITABLE, TERMINAL, Workspace


def add_source_arguments(parser):
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO, help="product checkout for setup")
    parser.add_argument("--commit", default="HEAD", help="product revision pinned when setup is submitted")


def terminal_client(args):
    from .tui.app import launch

    return launch(args)


def web_client(args):
    from .web import launch

    return launch(args)


def register(commands):
    terminal = commands.add_parser("tui", help="open the terminal command center")
    add_site_argument(terminal)
    add_source_arguments(terminal)
    terminal.set_defaults(handler=terminal_client)

    web = commands.add_parser("web", help="serve the command center on loopback")
    add_site_argument(web)
    add_source_arguments(web)
    web.add_argument("--port", type=int, default=8765, help="local port, 0 to select a free port")
    web.set_defaults(handler=web_client)

    run = commands.add_parser(
        "run",
        help="queue jobs that continue after disconnect",
        description=(
            "Queue one job per host and return immediately. Doctor checks the selected hosts. "
            "Ansible installs packages. Setup also prepares the product checkout. "
            "Ansible and setup run identity checks on the full inventory before changing selected hosts."
        ),
    )
    run.add_argument("kind", choices=KINDS)
    selection = run.add_mutually_exclusive_group(required=True)
    selection.add_argument("--host", action="append", help="repeat for several hosts")
    selection.add_argument("--all", action="store_true", help="all configured hosts")
    run.add_argument("--upgrade", action="store_true", help="upgrade native packages during Ansible or setup")
    add_source_arguments(run)
    status = commands.add_parser("status", help="show all host jobs or one attempt")
    status.add_argument("job", nargs="?")
    logs = commands.add_parser("logs", help="show the last 64 KiB of one job's log")
    logs.add_argument("job")
    logs.add_argument("--follow", "-f", action="store_true", help="stream until the job ends")
    for command in (run, status, logs):
        add_site_argument(command)
        command.set_defaults(handler=jobs)
        if command is not logs:
            command.add_argument("--json", action="store_true")
    controls = {
        "pause": "pause one job at its next checkpoint",
        "resume": "continue a paused job",
        "abort": "stop one job at a checkpoint and keep completed changes",
        "retry": "start another attempt for one failed or blocked job",
        "reconnect": "rejoin the original setup worker after contact was lost",
    }
    for action, description in controls.items():
        command = commands.add_parser(action, help=description, description=description)
        command.set_defaults(handler=jobs)
        command.add_argument("job")
        command.add_argument("--json", action="store_true")
        add_site_argument(command)

    hosts = commands.add_parser("hosts", help="list, add, edit or remove SSH hosts")
    add_site_argument(hosts)
    hosts.set_defaults(handler=manage_hosts)
    operations = hosts.add_subparsers(dest="operation", required=True)
    for action in ("list", "add", "edit", "remove"):
        parser = operations.add_parser(action)
        if action != "list":
            parser.add_argument("id")
        if action in ("add", "edit"):
            parser.add_argument("--platform", choices=HOST_IDS, help="defaults to the host ID")
            parser.add_argument("--ssh", required=action == "add", help="OpenSSH alias, hostname or address")
            parser.add_argument("--user", help="login, or an empty string to use SSH defaults")
            port = parser.add_mutually_exclusive_group()
            port.add_argument("--port", type=int, help="SSH port number")
            if action == "edit":
                port.add_argument(
                    "--clear-port", dest="port", action="store_const", const="", help="use the OpenSSH port"
                )
            parser.add_argument("--output-root", help="remote workspace directory")
            parser.add_argument("--build-jobs", type=int, help="native build concurrency")


def manage_hosts(args):
    workspace = Workspace(args.config)
    if args.operation == "list":
        hosts = workspace.hosts()
    else:
        changes = {key: value for key, value in vars(args).items() if key in EDITABLE and value is not None}
        hosts = workspace.update_host(args.operation, args.id, changes)
    print(json.dumps(hosts, indent=2))
    return 0


def find_job(center, identifier):
    rows = center.snapshot()["jobs"]
    if identifier is None:
        return rows
    for job in rows:
        if job["id"] == identifier:
            return [job]
    raise ValueError("Unknown job")


def jobs(args):
    center = Center(args.config)
    if args.action == "run":
        center = Center(args.config, repo=args.repo, commit=args.commit)
        rows = center.submit(args.kind, "all" if args.all else args.host, upgrade=args.upgrade)
    elif args.action == "status":
        rows = find_job(center, args.job)
        if args.job:
            rows[0]["issues"] = center.issues(args.job)
    elif args.action == "logs":
        offset = None
        while True:
            (row,) = find_job(center, args.job)
            page = center.logs(args.job, after=offset)
            print(page["text"], end="", flush=True)
            offset = page["end"]
            if not args.follow or (row["status"] in TERMINAL and not page["more"]):
                return 0
            if not page["more"]:
                time.sleep(0.5)
    else:
        rows = [center.control(args.job, args.action)]
    if args.json:
        print(json.dumps(rows, indent=2))
    elif not rows:
        print("No jobs yet.")
    elif args.action == "status" and args.job:
        print(job_details(rows[0], describe_issues(rows[0]["issues"])))
    else:
        print(f"{'JOB':<26} {'HOST':<16} {'ACTION':<10} {'STATUS':<14} PROGRESS")
        for job in rows:
            detail = job["detail"].splitlines()
            if job.get("can_reconnect"):
                detail = [f"Worker state unknown. Use reconnect {job['id']}", *detail]
            print(
                f"{job['id']:<26} {job['host']:<16} {job['kind']:<10} {job['status']:<14} "
                f"{detail[0] if detail else ''}"
            )
    return 0
