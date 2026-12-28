"""Run independent native Build assignments under one frozen plan."""

from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from datetime import timedelta
from pathlib import Path
import time

from lurker_build.common.commands import utc_now, utc_text
from lurker_build.common import console, control
from lurker_build.common.transport.contact import contacts
from lurker_build.common.inventory import Host, ordered_hosts
from lurker_build.common.records import atomic_json, read_json
from lurker_build.common.source import private_directory
from lurker_build.common.transport.ssh import SSH
from lurker_build.common.validation import seconds_left
from .abort_recovery import collected_result, recoverable
from .dispatch import dispatch, notice
from .stage import RELEASE_SECONDS, redact
from .verify import verify_host


def assignment(folder, plan, collecting):
    if not collecting and not plan.get("output"):
        return plan
    clock = private_directory(folder) / "deadline.json"
    if collecting:
        progress = folder / "progress.json"
        state = read_json(progress) if progress.exists() else {}
        if not state.get("intent") and not state.get("digest"):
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
    hosts = {
        name: Host(**(plan["hosts"][name] | {"ssh": site.hosts[name].ssh, "port": site.hosts[name].port}))
        for name in ordered_hosts(plan["hosts"])
    }
    results = {}
    packages = {}
    output = Path(plan["output"]) if plan.get("output") else None

    def accept(name, item):
        results[name] = item
        if output is not None and item["status"] == "PASS":
            try:
                verify_host(root, name, plan, item, {name: item["package"]}, output, collected=True)
            except (OSError, ValueError, KeyError, TypeError) as error:
                results[name] = item | {"status": "ERROR", "package": None, "problem": redact(str(error))}
            else:
                packages[name] = item["package"]
        result = results[name]
        problem = redact(result.get("problem") or "").strip().splitlines()
        detail = "  " + ascii(problem[-1][:240])[1:-1] if problem else ""
        if result.get("stages") and problem:
            detail += f"  {root}/hosts/{name}/logs"
        if console.active():
            success = "Source checks passed" if plan.get("controls") else "Package verified"
            console.active().progress(name, console.cause(result.get("problem") or success), status=result["status"])
            if result.get("problem"):
                console.active().note("WARNING" if result["status"] in {"ABORTED", "BLOCKED"} else "ERROR",
                                      console.cause(result["problem"]), name)
            console.active().stage("Build packages", len(results), len(hosts))
        else:
            notice(name, result["status"] + detail)

    def checkpoint():
        atomic_json(output / "manifest.json", {"schema": 1, "packages": packages})

    for name in hosts:
        folder = root / "hosts" / name
        path = folder / "collected.json"
        origin = plan.get("reused", {}).get(name)
        progress = folder / "progress.json"
        if collecting and not origin and not path.exists() and progress.exists():
            state = read_json(progress)
            if not state["intent"] and not state.get("lock") and state.get("blocked", {}).get("status") in {"BLOCKED", "ABORTED"}:
                accept(name, state["blocked"])
                continue
        if origin and not path.exists():
            raise ValueError(f"{name}: original receipt missing, refusing rebuild")
        if path.exists():
            item = read_json(path)
            if (item != read_json(folder / "terminal.json") or item["host"] != name
                    or item["operation"] != (origin or plan)["operation"]):
                raise ValueError("stored Build result differs from its native receipt")
            item = collected_result(folder, item)
            if collecting and not origin and recoverable(item):
                continue  # Re-observe the original worker and machine before checking cleanup.
            accept(name, item)
    if output is not None and results:
        checkpoint()
    pending = [name for name in hosts if name not in results]

    def run(name):
        host = hosts[name]
        try:
            folder = root / "hosts" / name
            current = assignment(folder, plan, collecting)

            pending_control = control.Control(folder)

            def aborted():
                # The first identity probe has finished. Until dispatch there
                # is no remote child, so this coordinator owns the pause.
                return pending_control.checkpoint(lambda: seconds_left(current["deadline"])) == "abort"

            identity, problem = resolve(name, until=current.get("collect_until", current["deadline"]),
                                        cancelled=None if collecting else aborted)
            if not collecting and aborted():
                return cancelled(name)
            if problem:
                return dict(host=name, operation=plan["operation"], status="BLOCKED", stages=[], package=None,
                            problem=redact(problem).replace(host.ssh, "[host]"))
            return dispatch(root, current, host, identity)
        except Exception as error:
            return dict(host=name, operation=plan["operation"], status="ERROR", stages=[], package=None,
                        problem=redact(str(error)).replace(host.ssh, "[host]"))

    def cancelled(name):
        return dict(host=name, operation=plan["operation"], status="ABORTED", stages=[], package=None,
                    problem="Aborted before worker launch")

    def finish(name, item):
        accept(name, item)
        if results[name]["status"] in {"BLOCKED", "ABORTED"}:
            progress = root / "hosts" / name / "progress.json"
            state = read_json(progress) if progress.exists() else dict(intent=False, lock=False, attempts=0)
            if state.get("lock"):
                results[name]["lock_retained"] = True
            elif not state["intent"]:
                atomic_json(progress, state | {"blocked": results[name]})
        if name in packages:
            checkpoint()

    with ThreadPoolExecutor(max_workers=site.parallel_hosts) as pool:
        selected = {key: hosts[key] for key in pending}
        order, resolve = contacts(pool, selected, plan["deadline"], SSH)
        if console.active():
            console.active().stage("Build packages", len(results), len(hosts))
            for name in order:
                console.active().progress(name, "Waiting for a worker", status="QUEUED")
        jobs = {}
        queue = list(order)
        reminder = time.monotonic() + 120
        while queue or jobs:
            for name in queue.copy():
                action = None if collecting else control.Control(root / "hosts" / name).update()
                if action == "pause":
                    continue  # Paused targets consume neither a worker slot nor a dispatch deadline.
                if action == "abort":
                    finish(name, cancelled(name))
                elif len(jobs) < site.parallel_hosts:
                    jobs[pool.submit(run, name)] = name
                else:
                    continue
                queue.remove(name)
            if jobs:
                done, _ = wait(jobs, timeout=0.5 if queue else 120, return_when=FIRST_COMPLETED)
                for future in done:
                    finish(jobs.pop(future), future.result())
            elif queue:
                time.sleep(0.25)
            if time.monotonic() >= reminder and (queue or jobs):
                names = ", ".join([*jobs.values(), *queue])
                notice("Build", f"{len(results)}/{len(hosts)} finished, waiting for {names}")
                reminder = time.monotonic() + 120
    for name in pending:
        receipt = root / "hosts" / name / "terminal.json"
        if receipt.exists() and results[name]["status"] in ("ERROR", "BLOCKED"):
            original = read_json(receipt)
            if (original.get("status") == "FAIL" and original.get("host") == name
                    and original.get("operation") == plan["operation"]):
                results[name] = original | {"collection_error": results[name]["problem"]}
    return {key: results[key] for key in hosts}
