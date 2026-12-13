"""Run independent native Build assignments under one frozen plan."""

from concurrent.futures import ThreadPoolExecutor
import time

from lurker_lab.common.commands import utc_now
from lurker_lab.common.inventory import HOST_IDS, Host
from lurker_lab.common.polling import poll
from lurker_lab.common.records import read_json
from lurker_lab.common.ssh import IDENTITY_PROBE, SSH, RemoteCommandError, RemoteError, inspect_hosts
from lurker_lab.common.validation import timestamp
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
    deadline = time.monotonic() + (timestamp(plan["deadline"]) - utc_now()).total_seconds()

    def probe(name):
        try:
            return SSH(hosts[name]).shell(IDENTITY_PROBE)
        except RemoteError as error:
            return error

    def inspect(probes):
        class Recorded:
            def __init__(self, host):
                self.reply = probes[host.id]

            def shell(self, script):
                if isinstance(self.reply, RemoteError):
                    raise self.reply
                return self.reply
        return inspect_hosts([hosts[key] for key in probes], Recorded)

    def run(name):
        host = hosts[name]
        try:
            if isinstance(initial[name], RemoteError) and not isinstance(initial[name], RemoteCommandError):
                def retry():
                    if first:
                        raise first.pop()
                    reply = probe(name)
                    if isinstance(reply, RemoteError):
                        raise reply
                    return True, reply
                first = [initial[name]]
                response = poll(retry, deadline, now=time.monotonic, sleep=time.sleep)
                valid, problems = inspect(initial | {name: response})
            else:
                valid, problems = identities, errors
            if name in problems:
                return dict(host=name, operation=plan["operation"], status="BLOCKED", stages=[], package=None,
                            problem=redact(problems[name]).replace(host.ssh, "[host]"))
            return dispatch(root, plan, host, valid[name])
        except Exception as error:
            return dict(host=name, operation=plan["operation"], status="ERROR", stages=[], package=None,
                        problem=redact(str(error)).replace(host.ssh, "[host]"))

    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        initial = dict(zip(pending, pool.map(probe, pending), strict=True))
        identities, errors = inspect(initial)
        results.update(zip(pending, pool.map(run, pending), strict=True))
    for name in pending:
        receipt = root / "hosts" / name / "terminal.json"
        if receipt.exists() and results[name]["status"] in ("ERROR", "BLOCKED"):
            original = read_json(receipt)
            if (original.get("status") == "FAIL" and original.get("host") == name
                    and original.get("operation") == plan["operation"]):
                results[name] = original | {"collection_error": results[name]["problem"]}
    return {key: results[key] for key in HOST_IDS}
