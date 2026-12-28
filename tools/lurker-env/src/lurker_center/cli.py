"""Command center operations available without a web or terminal UI."""

import json

from lurker_env.common.inventory import HOST_IDS, add_site_argument

from .workspace import EDITABLE, Workspace


def register(commands):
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
            parser.add_argument("--port", type=int, help="SSH port number")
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
