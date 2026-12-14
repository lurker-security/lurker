"""Run independent native Build assignments under one frozen plan."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.contact import contacts
from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.records import atomic_json, read_json
from lurker_lab.common.source import private_directory
from lurker_lab.common.ssh import SSH
from .dispatch import dispatch
from .stage import RELEASE_SECONDS, redact


def assignment(folder, plan, collecting):
    if not plan.get("output"):
        return plan
    clock = private_directory(folder) / "deadline.json"
    if collecting:
        progress = folder / "progress.json"
        if not progress.exists() or not read_json(progress)["intent"]:
            raise ValueError("no dispatched Build to collect")
        # Keep the original request intact, including for older operations.
        deadline = read_json(folder / "request.json")["deadline"]
        if clock.exists() and read_json(clock) != deadline:
            raise ValueError("Build deadline changed")
        return plan | {"deadline": deadline, "collect_until": utc_text(utc_now() + timedelta(minutes=5))}
    if clock.exists():
        return plan | {"deadline": read_json(clock)}
    limit = timedelta(seconds=RELEASE_SECONDS)
    deadline = utc_text(utc_now() + limit)
    atomic_json(clock, deadline)
    return plan | {"deadline": deadline}


def coordinate(root, plan, site, *, collecting=False):
    hosts = {name: Host(**(plan["hosts"][name] | {"ssh": site.hosts[name].ssh})) for name in HOST_IDS}
    results = {}
    for name in hosts:
        folder = root / "hosts" / name
        path = folder / "collected.json"
        if path.exists():
            item = read_json(path)
            if (item != read_json(folder / "terminal.json") or item["host"] != name
                    or item["operation"] != plan["operation"]):
                raise ValueError("stored Build result differs from its native receipt")
            results[name] = item
    pending = [name for name in hosts if name not in results]

    def run(name):
        host = hosts[name]
        try:
            current = assignment(root / "hosts" / name, plan, collecting)
            identity, problem = resolve(name, until=current.get("collect_until", current["deadline"]))
            if problem:
                return dict(host=name, operation=plan["operation"], status="BLOCKED", stages=[], package=None,
                            problem=redact(problem).replace(host.ssh, "[host]"))
            return dispatch(root, current, host, identity)
        except Exception as error:
            return dict(host=name, operation=plan["operation"], status="ERROR", stages=[], package=None,
                        problem=redact(str(error)).replace(host.ssh, "[host]"))

    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        selected = {key: hosts[key] for key in pending}
        order, resolve = contacts(pool, selected, plan["deadline"], SSH)
        results.update(zip(order, pool.map(run, order), strict=True))
    for name in pending:
        receipt = root / "hosts" / name / "terminal.json"
        if receipt.exists() and results[name]["status"] in ("ERROR", "BLOCKED"):
            original = read_json(receipt)
            if (original.get("status") == "FAIL" and original.get("host") == name
                    and original.get("operation") == plan["operation"]):
                results[name] = original | {"collection_error": results[name]["problem"]}
    return {key: results[key] for key in HOST_IDS}
