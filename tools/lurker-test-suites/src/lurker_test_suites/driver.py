"""Run one frozen archive independently of whichever client submitted it."""

import fcntl
import os
import stat
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path

if __name__ == "__main__":
    # The detached interpreter starts in isolated mode, with no user PYTHONPATH.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lurker_lab.common.commands import utc_now
from lurker_lab.common.records import json_bytes, read_json
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.suites.control import host_stopping
from lurker_lab.suites.coordinator import execute_round
from lurker_lab.suites.schema import timestamp

from lurker_test_suites.history import Run, registry
from lurker_test_suites.site import read_site, round_site


def checked_plan(run):
    plan = read_json(run.root / "round.json")
    if plan["round"] != run.id or sha256(json_bytes(plan)).hexdigest() != run.request["plan_sha256"]:
        raise ValueError("The frozen plan changed.")
    return plan


def execution_site(site, run):
    jobs = run.request["jobs"]
    for name, job in jobs.items():
        host = site.hosts.get(name)
        if not host or host.id != job["target"] or host.ssh != job["ssh"]:
            raise ValueError(f"Restore the original host and SSH alias for {name} before collecting.")
    return round_site(site, list(jobs))


def append_log(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    info = os.fstat(fd)
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        os.close(fd)
        raise ValueError("Unsafe coordinator log.")
    return fd


def spawn(site, run):
    """Acquire before fork. A concurrent restart cannot dispatch another coordinator."""
    lease = run.acquire()
    try:
        with open(run.directory / "coordinator.log", "ab", opener=append_log) as log:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    "-u",
                    str(Path(__file__).resolve()),
                    str(site.path),
                    run.id,
                    str(lease),
                ],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                pass_fds=(lease,),
                start_new_session=True,
            )
    except Exception as error:
        run.fail(error)
        raise
    finally:
        os.close(lease)
    # Reap children in long-lived clients without tying their lifetime to the client.
    threading.Thread(target=process.wait, daemon=True).start()
    return process


@contextmanager
def capacity(site, run, plan):
    """Share the site's native concurrency limit across detached rounds and clients."""
    count = min(len(plan["hosts"]), site.parallel_hosts)
    root = registry(site) / "slots"
    with ExitStack() as slots:
        while True:
            # Even a stopped round may have an original worker to collect.
            if all(host_stopping(run.launch, plan, host) for host in plan["hosts"]) and not any(
                (run.launch / h / "owner.json").exists() for h in plan["hosts"]
            ):
                break
            if timestamp(plan["deadline"]) <= utc_now():
                break
            taken = 0
            with collection_lock(root, wait=True):
                for number in range(site.parallel_hosts):
                    try:
                        slots.enter_context(collection_lock(root / str(number)))
                    except ValueError as error:
                        if isinstance(error.__cause__, BlockingIOError):
                            continue
                        raise
                    taken += 1
                    if taken == count:
                        break
                if taken == count:
                    break
                slots.close()
            time.sleep(1)
        yield


def drive(site, run, lease):
    os.set_inheritable(lease, False)
    if not os.path.samestat(os.fstat(lease), (run.directory / "driver.lock").lstat()):
        raise ValueError("Coordinator lease belongs to another run.")
    fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        plan = checked_plan(run)
        with capacity(site, run, plan):
            current = read_site(site.path)
            if current.output_root != site.output_root:
                raise ValueError("The coordinator output root changed.")
            selected = execution_site(current, run)
            run.finish(execute_round(run.root, selected))
    except Exception as error:
        run.fail(error)
        raise
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    config, identifier, descriptor = sys.argv[1:]
    inventory = read_site(Path(config))
    raise SystemExit(drive(inventory, Run(inventory, identifier), int(descriptor)))
