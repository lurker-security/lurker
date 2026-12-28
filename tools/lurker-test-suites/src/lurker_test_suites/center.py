"""One file-backed command center shared by the CLI, TUI and loopback server."""

from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

from lurker_lab.common.layout import prepare_layout
from lurker_lab.common.packages import SUFFIX, read_release, release_path
from lurker_lab.common.records import json_bytes, load_json, read_json, sync_directory
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.suites.abort import send_stop
from lurker_lab.suites.build_files import check_file
from lurker_lab.suites.control import host_stopping, request_action
from lurker_lab.suites.frozen import verify_archive
from lurker_lab.suites.planning.exclusions import load_exclusions
from lurker_lab.suites.planning.groups import GROUPS
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from lurker_lab.suites.qa_planner import prepare_qa
from lurker_lab.suites.retention import recovered

from .catalog import Catalog, campaigns, partitions
from .driver import checked_plan, execution_site, spawn
from .history import FINISHED, ROUND, Run, optional, registry
from .site import edit_host, initialize, read_site, round_site
from .site import hosts as host_info


def revision(site):
    return sha256(json_bytes([site.sha256, campaigns(site.path), load_exclusions(site)])).hexdigest()


def check_revision(site, expected):
    if expected is not None and expected != revision(site):
        raise ValueError("The inventory or campaigns changed. Refresh and review your selection.")


def builds(site):
    """List publications without rehashing every package at every dashboard refresh."""
    parent = site.roots["package_root"]
    result = []
    for path in sorted(parent.glob("build-*"), reverse=True):
        try:
            read_release(release_path(parent, path.name), ())
            packages = read_json(path / "manifest.json")["packages"]
            if packages:
                result.append({"id": path.name, "targets": sorted(packages)})
        except (OSError, ValueError, KeyError, TypeError):
            # The builder can publish or retire a release during discovery.
            continue
    return result


def actions(job):
    status = job["status"]
    if status in FINISHED:
        if job.get("recovery_required") or status == "passed":
            return []
        return ["retry"]
    if status == "interrupted":
        return ["collect", "abort"] if job.get("can_abort") else ["collect"]
    if status in {"aborting", "collecting"}:
        return []
    if status in {"paused", "pausing"}:
        return ["resume", "abort"]
    return ["pause", "abort"]


def decorate(run, job):
    if job.get("recovery_required"):
        # An out-of-band native recovery can release a retained lock later.
        entry = optional(run.root / "collection" / (job["target"] + ".json"))
        if entry and recovered(run.root, entry):
            job["recovery_required"] = False
    return job | {"actions": actions(job)}


def history(site):
    rows = []
    root = registry(site)
    for path in root.iterdir():
        if not ROUND.fullmatch(path.name) or not (path / "run.json").exists():
            continue
        private_directory(path)
        run = Run(site, path.name)
        rows.extend(decorate(run, job) for job in run.jobs())
    return sorted(rows, key=lambda j: (j["created"], j["round"]), reverse=True)


class Reservations:
    """One workspace can have several inventories naming the same SSH destination."""

    def __init__(self, jobs):
        active = [j for j in jobs if j["status"] not in FINISHED or j.get("recovery_required")]
        self.names = {j["host"]: j["id"] for j in active}
        self.aliases = {j["ssh"]: j["id"] for j in active}

    def lookup(self, name, alias):
        return self.names.get(name) or self.aliases.get(alias)

    def hosts(self, site):
        return [h | {"reserved_by": self.lookup(h["id"], h["ssh"])} for h in host_info(site)]

    def require_idle(self, site, names, new_alias=None):
        for name in names:
            current = site.hosts.get(name)
            job = self.lookup(name, current.ssh if current else None) or self.aliases.get(new_alias)
            if job:
                raise ValueError(f"{name} still has an active or unresolved job. Check {job}.")


def resolve(site, job_id):
    if not isinstance(job_id, str):
        raise TypeError("Expected a job ID.")
    identifier, _, name = job_id.partition(".")
    run = Run(site, identifier)
    if not (run.directory / "run.json").exists() or name not in run.request["jobs"]:
        raise ValueError("Unknown job.")
    private_directory(run.directory)
    return run, name


def publish(source, destination, rollback):
    private_directory(destination.parent)
    if destination.is_symlink() or destination.exists():
        raise ValueError("This round ID is already in use.")
    source.rename(destination)
    rollback.callback(destination.rename, source)
    sync_directory(destination.parent)


@contextmanager
def submission(site):
    """Unpublished archives, pins and index entries succeed or fail together."""
    prepare_layout(site.roots, "test_root")
    with (
        TemporaryDirectory(prefix=".submission-", dir=site.roots["test_root"]) as directory,
        ExitStack() as rollback,
    ):
        yield Path(directory), rollback
        rollback.pop_all()


def published_packages(site, names, build, files):
    if not isinstance(files, dict) or not files.keys() <= set(names):
        raise ValueError("Choose build files only for selected hosts.")
    for name, path in files.items():
        check_file(site.hosts[name].id, path)
    required = [name for name in names if name not in files]
    if not required:
        return {}
    if build is None:
        raise ValueError("Choose a published build or a build file for " + ", ".join(required) + ".")
    targets = {site.hosts[name].id for name in required}
    packages, _ = read_release(release_path(site.roots["package_root"], build), targets)
    for target, item in packages.items():
        if "problem" in item:
            raise ValueError(f"{target} · {item['problem']}")
    return packages


def retry_file(run, previous):
    """Use only the archived copy, never a mutable operator path or another publication."""
    target = previous["target"]
    frozen = verify_archive(run.root)
    item = load_json(frozen["files"]["packages.json"])[target]
    if (
        frozen["plan"] != checked_plan(run)
        or target not in load_json(frozen["files"]["inventory.json"]).get("build_files", [])
        or item["sha256"] != previous["package"]
        or item["path"] != f"{target}/{previous['build_file']}"
    ):
        raise ValueError("The original build file assignment changed.")
    root = run.root / "manual"
    if root.is_symlink() or (root / target).is_symlink():
        raise ValueError("The saved build file directory changed.")
    return root / item["path"]


class Center:
    def __init__(self, config: Path):
        self.config = Path(config).absolute()

    def needs_setup(self):
        try:
            self.config.lstat()
        except FileNotFoundError:
            return True
        return False

    def setup(self, output_root, parallel_hosts):
        if not isinstance(output_root, str) or not output_root or len(output_root) > 4096:
            raise ValueError("Choose the coordinator workspace.")
        if not output_root.startswith(("/", "~/")):
            raise ValueError("Enter an absolute path on the coordinator.")
        site = initialize(self.config, Path(output_root).expanduser(), parallel_hosts)
        return {"config": str(site.path), "output_root": str(site.output_root)}

    def site(self):
        site = read_site(self.config)
        prepare_layout(site.roots, "test_root")
        private_directory(registry(site))
        return site

    @contextmanager
    def editing(self, expected=None):
        site = self.site()
        with collection_lock(registry(site), wait=True):
            current = self.site()
            if registry(current) != registry(site):
                raise ValueError("The output directory changed. Refresh first.")
            check_revision(current, expected)
            yield current

    def overview(self):
        site = self.site()
        jobs = history(site)
        return {
            "revision": revision(site),
            "hosts": Reservations(jobs).hosts(site),
            "targets": PLATFORMS,
            "campaigns": campaigns(site.path),
            "groups": GROUPS,
            "builds": builds(site),
            "package_suffixes": SUFFIX,
            "package_root": str(site.roots["package_root"]),
            "parallel_hosts": site.parallel_hosts,
            "jobs": jobs,
        }

    def matrix(self, campaign="default", expected=None):
        site = self.site()
        check_revision(site, expected)
        return Catalog(site).matrix(campaign)

    def update_host(self, action, name, fields, expected=None):
        with self.editing(expected) as site:
            reservations = Reservations(history(site))
            reservations.require_idle(site, [name], fields.get("ssh") if isinstance(fields, dict) else None)
            updated = edit_host(site, action, name, fields)
            return reservations.hosts(updated)

    def detail(self, job_id):
        run, name = resolve(self.site(), job_id)
        return decorate(run, run.detail(name))

    def case_log(self, job_id, key):
        run, name = resolve(self.site(), job_id)
        return run.case_log(name, key)

    def submit(
        self, build=None, campaign="default", hosts=None, matrix=None, expected=None, *, build_files=None
    ):
        with self.editing(expected) as site:
            files = {} if build_files is None else build_files
            if hosts is None:
                hosts = list(files) if files and build is None else list(site.hosts)
            return self._submit(site, build, campaign, hosts, matrix, files)

    def _submit(self, site, build, campaign, names, matrix, files, retry=None):
        initial = revision(site)
        catalog = Catalog(site)
        selected = catalog.select(campaign, names, matrix)
        Reservations(history(site)).require_idle(site, names)
        packages = published_packages(site, names, build, files)
        retry_of = retry[0] if retry else None
        prepared = []
        # Keep provisional archives private until every target has frozen successfully.
        with submission(site) as (staging, rollback):
            for batch in partitions(site, names):
                choices = {name: selected[name] for name in batch}
                plan = catalog.plan(campaign, choices, complete=matrix is None)
                overrides = {site.hosts[name].id: files[name] for name in batch if name in files}
                if overrides:
                    plan["build_files"] = overrides
                root = prepare_qa(round_site(site, batch), build, staging=staging, **plan)
                if len(overrides) < len(batch):
                    pin = release_path(site.roots["package_root"], build) / (".using-" + root.name)
                    rollback.callback(pin.unlink, missing_ok=True)
                run = Run(site, root.name, staging=staging)
                record = run.register(
                    site, batch, campaign, catalog.campaigns[campaign]["label"], choices, retry_of
                )
                for name, item in record["jobs"].items():
                    target = item["target"]
                    expected = {key: catalog.cells[key][target].digest for key in choices[name]}
                    if retry and any(item[key] != retry[1][key] for key in ("package", "recipes")):
                        raise ValueError("The package or test recipes changed. Start a new run instead.")
                    if name in files:
                        matches = item.get("build_file") == Path(files[name]).name
                    else:
                        matches = item["package"] == packages[target]["sha256"] and "build_file" not in item
                    if not matches or item["recipes"] != expected:
                        raise ValueError(f"The package or recipes changed on {name} during preparation.")
                prepared.append((run, Run(site, run.id)))
            check_revision(read_site(site.path), initial)
            for source, destination in prepared:
                publish(source.root, destination.root, rollback)
            for source, destination in prepared:
                publish(source.directory, destination.directory, rollback)
        batches = [run for _, run in prepared]
        # No worker can start before all the requested assignments are frozen.
        for run in batches:
            spawn(site, run)
        return [decorate(run, job) for run in batches for job in run.jobs()]

    def control(self, job_id, action):
        notification = None
        with self.editing() as site:
            run, name = resolve(site, job_id)
            job = decorate(run, run.detail(name))
            if action not in job["actions"]:
                if action == "retry" and job.get("recovery_required"):
                    raise ValueError(
                        f"Cannot retry until native cleanup is verified on {name}. Check the job report."
                    )
                raise ValueError(f"Cannot {action} a {job['status']} job.")
            if action == "retry":
                previous = run.request["jobs"][name]
                current = site.hosts.get(name)
                if not current or current.id != job["target"] or current.ssh != job["ssh"]:
                    raise ValueError("Restore the original host and SSH alias before retrying.")
                files = {name: retry_file(run, previous)} if "build_file" in previous else {}
                return self._submit(
                    site,
                    None if files else job["build"],
                    job["campaign"],
                    [name],
                    {name: previous["selected"]},
                    files,
                    (job_id, previous),
                )
            plan = checked_plan(run)
            if action == "collect":
                execution_site(site, run)
                spawn(site, run)
            elif action == "abort" and job["status"] == "interrupted":
                selected = execution_site(site, run)
                target = job["target"]
                frozen = verify_archive(run.root)
                if frozen["plan"] != plan:
                    raise ValueError("The frozen plan changed.")
                request_action(run.launch, plan, target, action)
                notification = (run.root, selected, target, frozen["plan_sha256"])
                # Restarting collection before every stop is recorded could launch an unselected peer.
                if all(host_stopping(run.launch, plan, host) for host in plan["hosts"]):
                    spawn(site, run)
            else:
                request_action(run.launch, plan, job["target"], action)
        if notification:
            # The SSH operation can take time. The durable stop already prevents another launch.
            send_stop(*notification)
        return [decorate(run, row) for row in run.jobs() if row["host"] == name]
