"""Command-center subcommands. Keep coordinator-only imports off the worker."""

import argparse
import json

from ..common.inventory import HOST_IDS, add_site_argument
from . import hosts


def add_commands(commands):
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
        site = hosts.edit(args.config, args.action, args.host, fields)
    print(json.dumps([hosts.describe(host) for host in site.hosts.values()], indent=2))
    return 0
