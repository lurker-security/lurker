"""Run independent native Build assignments under one frozen plan."""

from concurrent.futures import ThreadPoolExecutor

from lurker_lab.common.contact import contacts
from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.records import read_json
from lurker_lab.common.ssh import SSH
from .dispatch import dispatch
from .stage import redact


def coordinate(root, plan, site):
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
            identity, problem = resolve(name)
            if problem:
                return dict(host=name, operation=plan["operation"], status="BLOCKED", stages=[], package=None,
                            problem=redact(problem).replace(host.ssh, "[host]"))
            return dispatch(root, plan, host, identity)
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
