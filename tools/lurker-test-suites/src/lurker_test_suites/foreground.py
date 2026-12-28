"""Show synchronous all/pilot jobs in the same history as detached submissions."""

import os
import sys
from contextlib import redirect_stdout
from threading import Lock

from lurker_lab.common.records import read_json
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.suites.planning.groups import OPERATIONS

from .center import history, require_idle
from .driver import append_log, capacity, checked_plan, execution_site
from .history import ROUND, Run, registry


class Tee:
    def __init__(self, log):
        self.console = sys.stdout
        self.log = log
        self.lock = Lock()

    def write(self, text):
        with self.lock:
            self.log.write(text)
            return self.console.write(text)

    def flush(self):
        with self.lock:
            self.log.flush()
            self.console.flush()


def tracked(site, root, execute):
    plan = read_json(root / "round.json")
    names = plan["hosts"]
    recipes = read_json(root / "catalog.json")["recipes"]
    selected = {name: [] for name in names}
    for row in plan["plan"]:
        recipe = recipes[row["recipe_sha256"]]
        if row["id"] not in OPERATIONS and not recipe["parameters"].get("not_applicable"):
            selected[row["host"]].append(row["key"].split("/", 1)[1])
    run = Run(site, root.name)
    with collection_lock(registry(site), wait=True):
        require_idle(history(site), names)
        label = "Default" if root.parent.name == "rounds" else "CLI pilot"
        run.register(site, names, "default", label, selected)
        descriptor = run.acquire()
    try:
        with (
            open(run.directory / "coordinator.log", "a", encoding="utf-8", opener=append_log) as log,
            redirect_stdout(Tee(log)),
            capacity(site, run, plan),
        ):
            result = execute(root, site)
            run.finish(result)
            return result
    except Exception as error:
        run.fail(error)
        raise
    finally:
        os.close(descriptor)


def update_report(site, root, result):
    """Index a later collect or abort publication. Keep the current coordinator authoritative."""
    if ROUND.fullmatch(root.name):
        run = Run(site, root.name)
        if (run.directory / "run.json").is_file() and not run.running():
            run.finish(result)


def archive_site(site, root, name=None):
    """Translate a managed inventory only through the registered, frozen assignment."""
    if ROUND.fullmatch(root.name):
        run = Run(site, root.name)
        if (run.directory / "run.json").exists():
            if root != run.root:
                raise ValueError("The archive is in the wrong directory.")
            checked_plan(run)
            site = execution_site(site, run)
            if name is not None and name in run.request["jobs"]:
                name = run.request["jobs"][name]["target"]
    if name is not None and (name not in site.hosts or name not in read_json(root / "round.json")["hosts"]):
        raise ValueError("Choose a host assigned to this round.")
    return site, name
