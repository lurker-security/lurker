"""One Build command surface for terminal, HTTP and scripting clients."""

from pathlib import Path

from ..common import control
from ..common.source import private_directory
from ..engine.plan import DEFAULT_OUTPUT, prepare
from . import history, hosts, runner

REPOSITORY = Path(__file__).resolve().parents[5]


def check_available(site, names, *, reuse_from=None):
    """Serialize new assignments locally. Native machine locks remain authoritative."""
    jobs, _ = history.jobs(site)
    if reuse_from:
        # prepare() verifies these saved packages or rejects the retry. No SSH work is scheduled for them.
        names = set(names) - {job["host"] for job in jobs
                              if job["operation"] == reuse_from and job["status"] == "PASS"}
    for job in jobs:
        if job["host"] in names and (job["active"] or job["uncertain"]):
            raise ValueError(f"{job['host']} already has outstanding work in {job['operation']}")


def check_edit(site, name):
    if any(job["host"] == name and job["active"] for job in history.jobs(site)[0]):
        raise ValueError(f"{name} is active. Wait for its job to finish before editing this host.")


class CommandCenter:
    def __init__(self, config, repo=REPOSITORY):
        self.config = Path(config).absolute()
        self.repo = Path(repo).resolve()

    def snapshot(self):
        site = hosts.inventory(self.config)
        jobs, warnings = history.jobs(site)
        busy = {job["host"] for job in jobs if job["active"] or job["uncertain"]}
        for job in jobs:
            if job["host"] in busy and "retry" in job["actions"]:
                job["actions"].remove("retry")
        return {
            "hosts": [hosts.describe(host) | {"busy": host.id in busy} for host in site.hosts.values()],
            "targets": hosts.TARGETS,
            "config_version": site.sha256,
            "jobs": jobs,
            "warnings": warnings,
            "parallel_hosts": site.parallel_hosts,
            "keep_builds": site.keep_builds,
        }

    def edit(self, action, name, fields, *, expected=None):
        return hosts.edit(self.config, action, name, fields, expected=expected, check=check_edit)

    def logs(self, job, name="host.log", before=None):
        return history.log_page(hosts.inventory(self.config), job, name, before)

    def follow(self, job):
        return history.follow(hosts.inventory(self.config), job)

    def start(self, names=None, revision="HEAD", kind="build", *, expected=None):
        if not isinstance(revision, str) or not revision.isprintable() or not 1 <= len(revision) <= 256:
            raise ValueError("Enter a Git revision")
        if kind not in ("build", "validate"):
            raise ValueError("Choose a build or validation")
        if names is not None and not isinstance(names, list):
            raise TypeError("Expected a list of host IDs")
        with hosts.site_lock(self.config):
            site = hosts.inventory(self.config)
            if expected is not None and expected != site.sha256:
                raise ValueError("The inventory changed. Refresh before starting a build.")
            return self._start(site, names, revision, kind)

    def _start(self, site, names, revision, kind, retry_of=None):
        selected = site.select(names)
        check_available(site, selected.hosts)
        root = prepare(
            selected, self.repo, revision, DEFAULT_OUTPUT if kind == "build" else None, retry_of=retry_of
        )
        runner.launch(root, self.config, "all" if kind == "build" else "validate")
        return root.name

    def action(self, job, action):
        if action in ("retry", "collect"):
            with hosts.site_lock(self.config):
                site, root, plan, item = self._lookup(job, action)
                if action == "collect":
                    # Collection only observes the original claims, even for a validation job.
                    site.select(plan["hosts"])
                    runner.launch(root, self.config, "collect")
                    return root.name
                return self._start(site, [item["host"]], item["commit"], item["kind"], retry_of=job)

        if action not in ("pause", "resume", "abort"):
            raise ValueError("Invalid job action")
        # Pause and abort stay responsive during an unrelated Git bundle preparation.
        site = hosts.inventory(self.config)
        root, _, name = history.locate(site, job)
        folder = private_directory(history.host_folder(root, name))
        with hosts.site_lock(folder / control.REQUEST):
            _, current, _, _ = self._lookup(job, action)
            if current != root:
                raise ValueError("The Build directory changed")
            previous = control.read(folder)
            sequence = previous["sequence"] + 1 if previous else 1
            control.deliver(folder, {"action": action, "sequence": sequence})
        return root.name

    def _lookup(self, job, action):
        site = hosts.inventory(self.config)
        root, plan, name = history.locate(site, job)
        item = next(entry for entry in history.operation_jobs(site, root, plan) if entry["host"] == name)
        if action not in item["actions"]:
            raise ValueError(f"Cannot {action} {name} while its status is {item['status']}")
        return site, root, plan, item
