"""Only allow the production file/worker/log protocol inside this test's sandbox."""

import json
import os
import sys
from pathlib import Path


def respond(command, here):
    sys.path.insert(0, os.environ["LURKER_TEST_SRC"])
    from lurker_env.common.log_collection import READ_LOGS
    from lurker_env.common.source import RECEIVE
    from lurker_env.common.transport.jobs import REMOTE

    def inside(path):
        if not Path(path).resolve().is_relative_to(here.resolve()):
            raise ValueError("Outside the disposable setup fixture")
        return Path(path)

    worker = str(here / "fixture-worker")
    if "configured_python=" in command[2]:
        print(f"python\t{worker}\ngit\t/usr/bin/git")
        return
    if command[:2] != [worker, "-c"]:
        raise ValueError("Unknown fixture transport")
    code, *args = command[2:]
    if "sys.version_info" in code:
        print(json.dumps({"python": worker, "version": sys.version_info[:3]}))
        return
    if code == REMOTE:
        inside(args[0])
        inside(args[3])
        if args[2] == "launch":
            request = json.loads(inside(args[4]).read_text())
            if request["python"] != worker:
                raise ValueError("Unexpected worker")
            for root in request["host"]["roots"].values():
                inside(root)
        if args[2] == "manage" and (here / "disconnect").exists():
            print("fixture observer stopped", file=sys.stderr)
            sys.exit(1)
    elif code in (RECEIVE, READ_LOGS):
        inside(args[0])
    else:
        raise ValueError("Unknown fixture protocol")
    os.execv(sys.executable, [sys.executable, "-IB", "-c", code, *args])
