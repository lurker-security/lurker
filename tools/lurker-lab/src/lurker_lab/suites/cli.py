"""Independent qualification commands with fixed report verdict exit codes."""

import argparse
from pathlib import Path
import re
import sys

from lurker_lab.common.records import json_bytes
from .publication import replay_snapshot
from .snapshots import exit_code


class UsageParser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(64, self.prog + ": " + message + "\n")


def round_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,127}", value):
        raise ValueError("invalid round ID")
    return value


def main(argv=None, default_repo=None):
    parser = UsageParser(prog="lurker-test")
    commands = parser.add_subparsers(dest="action", required=True)
    report = commands.add_parser("report")
    report.add_argument("--round", required=True)
    report.add_argument("--output-root", type=Path, required=True)
    report.add_argument("--revision", type=int)
    report.add_argument("--host")
    args = parser.parse_args(argv)
    try:
        directory = args.output_root / round_id(args.round)
        result = replay_snapshot(directory, args.revision, args.host or "round")
        sys.stdout.write(json_bytes(result).decode())
        return exit_code(result["verdict"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        print(str(error), file=sys.stderr)
        return 64


if __name__ == "__main__":
    raise SystemExit(main())
