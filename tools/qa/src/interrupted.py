"""Collect the original case records after a worker stopped before publication."""

from contextlib import nullcontext
from hashlib import sha256
from inspect import getsource
from pathlib import Path
from tempfile import TemporaryDirectory

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.layout import qa_directory
from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_bytes, atomic_json, read_json, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.common.transport.guest_reboot import owner_record, same_machine
from lurker_lab.common.transport.ssh import Identity, SSH

from .bundles import load_json, publish_manifest
from .cases import Case
from .classification import case_path
from .collection import ingest
from .evidence_transfer import unpack_bundle
from .planning.execution_order import execution_order
from .progress import observed_progress
from .receipts import host_record, receipt
from .reports.native_report import publish_host_report


def stream_facts(tools, digest, job, facts, expected, key="", checkpoint_hash=""):
    """Read a stopped worker's files without creating files on the host."""
    import hashlib
    import io
    from pathlib import Path
    import sys
    import tarfile

    if hashlib.sha256(Path(tools).read_bytes()).hexdigest() != digest:
        raise ValueError("The original worker tools changed.")
    sys.path.insert(0, tools)
    from lurker_lab.common.records import json_bytes, load_json
    from lurker_lab.suites.bundles import regular_bytes, tree_files

    job, facts = Path(job), Path(facts)
    raw = regular_bytes(job, "request.json")
    request = load_json(raw)
    claim = load_json(regular_bytes(job, "claim.json"))
    if (job.name != request["round"] or hashlib.sha256(raw).hexdigest() != expected
            or claim != dict(module="lurker_lab.suites.worker", request_sha256=expected,
                             tools_sha256=digest, token=request["token"])
            or (not key and (job / "terminal.json").exists()) or (facts.parent / "bundle").exists()):
        raise ValueError("The worker claim changed or the worker has a terminal result.")
    record = dict(request_sha256=expected)
    if key:
        name = hashlib.sha256(key.encode()).hexdigest()
        raw = regular_bytes(job, "reboot-" + name + ".json")
        if hashlib.sha256(raw).hexdigest() != checkpoint_hash or (job / ("reboot-" + name) / "claim.json").exists():
            raise ValueError("The reboot checkpoint changed or a continuation started.")
        checkpoint = load_json(raw)
        if checkpoint["case_key"] != key or checkpoint["token"] != request["token"]:
            raise ValueError("The reboot checkpoint belongs to another case.")
        record["completed_keys"] = checkpoint["completed_keys"]
        record["boot_ids"] = checkpoint["boot_ids"]
    else:
        record["progress"] = load_json(regular_bytes(job, "progress.json"))
        name = hashlib.sha256(record["progress"]["current_key"].encode()).hexdigest()
    record["current"] = load_json(regular_bytes(job, "cases/" + name + "/claim.json"))
    try:
        grant = regular_bytes(job, "cases/" + name + "/resources.json")
    except FileNotFoundError:
        pass
    else:
        record["resources_sha256"] = hashlib.sha256(grant).hexdigest()
    files = {}
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|gz") as archive:
        def add(path, data):
            entry = tarfile.TarInfo(path)
            entry.mode, entry.size = 0o600, len(data)
            archive.addfile(entry, io.BytesIO(data))
            files[path] = dict(path=path, bytes=len(data), sha256=hashlib.sha256(data).hexdigest())

        for path in tree_files(facts):
            if not path.startswith(("cases/", "logs/", "screenshots/", "evidence/")) or path == "evidence/interruption.json":
                raise ValueError("Unexpected file in an interrupted worker directory.")
            add(path, regular_bytes(facts, path))
        add("evidence/interruption.json", json_bytes(record))
        add("manifest.json", json_bytes(dict(schema=1, round=request["round"], host=request["host"]["id"],
                                           plan_sha256=request["plan_sha256"], files=[files[p] for p in sorted(files)])))


def interrupted_rows(frozen, host, bundle):
    plan, recipes = frozen["plan"], frozen["catalog"]["recipes"]
    rows = execution_order([r for r in plan["plan"] if r["host"] == host], recipes)
    record = bundle.json("evidence/interruption.json")
    if "completed_keys" in record:
        count = len(record["completed_keys"])
        if record["completed_keys"] != [r["key"] for r in rows[:count]]:
            raise ValueError("The reboot checkpoint differs from the execution order.")
    else:
        progress = observed_progress(dict(status="running", progress=record["progress"]), plan, host)
        if not progress or not 0 < progress["completed"] < len(rows):
            raise ValueError("No interrupted product case follows a completed installation.")
        count = progress["completed"]
        if progress["last_key"] != rows[count - 1]["key"] or progress["current_key"] != rows[count]["key"]:
            raise ValueError("The worker position differs from the execution order.")
    if not 0 < count < len(rows) or rows[0]["id"] != "B05":
        raise ValueError("Missing installation or active case.")
    current = rows[count]
    claim = record["current"]
    if (claim["key"] != current["key"] or claim["plan_sha256"] != frozen["plan_sha256"]
            or claim["recipe_sha256"] != current["recipe_sha256"]
            or {p for p in bundle.files if p.startswith("cases/")} != {case_path(r["key"]) for r in rows[:count]}):
        raise ValueError("The completed cases differ from the recorded worker position.")
    for row in rows[:count]:
        value, recipe = bundle.json(case_path(row["key"])), recipes[row["recipe_sha256"]]
        receipt(value, row, plan, frozen["plan_sha256"], recipe["assertions"],
                exclusion=recipe["parameters"].get("not_applicable"))
        if value["cleanup"] not in {"clean", "not-needed"}:
            raise ValueError("A completed case retained a resource before the interruption.")
    return rows[0], current, rows[count + 1:]


def collect_interrupted(root, frozen, host, identity, publication_lock=None, *, reboot=None):
    """A different boot proves the original worker can no longer write a receipt."""
    plan, stamp = frozen["plan"], frozen["plan_sha256"]
    launch = root / "launch" / host.id
    request = read_json(launch / "request.json")
    before = Identity(**request["identity"])
    roots = host.resolved_roots(before.home)
    job = qa_directory(roots, plan["round"])
    expected = sha256_file(launch / "request.json")
    owner = owner_record(before, request["token"], plan["round"])
    kernel_changed = before.release != identity.release
    if (not same_machine(before, identity) or kernel_changed != bool(reboot)
            or before.boot == identity.boot
            or request["round"] != plan["round"] or request["plan_sha256"] != stamp
            or request["host"] != load_json(frozen["files"]["inventory.json"])["hosts"][host.id]
            or request["tools_sha256"] != sha256(frozen["files"]["tools.zip"]).hexdigest()
            or read_json(launch / "launch-intent.json") != {"request_sha256": expected}
            or read_json(launch / "dispatch.json")["job_root"] != str(job)):
        raise ValueError("The interrupted worker has no verified boot change and original dispatch.")
    transport = SSH(host)
    lock = HostLock(transport, before, request["token"], plan["round"])
    if lock.inspect() != owner:
        raise ValueError("The interrupted worker no longer owns the host.")
    facts = Path(roots["result_root"]) / plan["round"] / host.id / "facts"
    program = "import sys\n" + getsource(stream_facts) + "\nstream_facts(*sys.argv[1:])"
    args = [request["tools_path"], request["tools_sha256"], str(job), str(facts), expected]
    if reboot:
        args.extend([reboot["case_key"], reboot["checkpoint_sha256"]])
    parent = private_directory(root / "incoming" / host.id)
    with TemporaryDirectory(dir=parent) as directory:
        work = Path(directory)
        output = transport.run([request["python"], "-IB", "-c", program, *args], timeout=300)
        raw = work / "partial.tar.gz"
        atomic_bytes(raw, output.stdout)
        bundle = unpack_bundle(raw, sha256_file(raw), work / "facts", plan["round"], host.id, stamp, None)
        if lock.inspect() != owner or bundle.json("evidence/interruption.json")["request_sha256"] != expected:
            raise ValueError("The interrupted worker changed during collection.")
        if reboot:
            record = bundle.json("evidence/interruption.json")
            if record["current"]["key"] != reboot["case_key"] or identity.boot in record["boot_ids"]:
                raise ValueError("The active case or boot differs from the kernel interruption.")
            atomic_json(bundle.root / "evidence/kernel-change.json",
                        dict(key=reboot["case_key"], before=before.release, after=identity.release))
        finish_interrupted(frozen, host.id, request, bundle, work)
        publish_host_report(root, host.id, bundle.root, work / "bundle", utc_text(utc_now()))
        with publication_lock if publication_lock is not None else nullcontext():
            return ingest(root, plan, stamp, host.id, work / "bundle")


def finish_interrupted(frozen, host, request, bundle, work):
    plan, stamp = frozen["plan"], frozen["plan_sha256"]
    first, current, remaining = interrupted_rows(frozen, host, bundle)
    installed = bundle.json(case_path(first["key"]))
    original = request["identity"]
    preflight = bundle.json("evidence/preflight.json")
    package = load_json(frozen["files"]["packages.json"])[host]
    if (preflight["identity"] != original or installed["status"] != "PASS"
            or installed["artifact_sha256"] != package["sha256"]):
        raise ValueError("The original installation or host differs.")
    # Leave the active case without a receipt. Its missing result is an error.
    for row in remaining:
        recipe = frozen["catalog"]["recipes"][row["recipe_sha256"]]
        Case(plan, row, recipe, stamp, bundle.root, work / "unstarted", aborted=True).finish()
    transaction = sha256((stamp + "/" + first["key"]).encode()).hexdigest()[:32]
    packages = [dict(name=name, kind=kind, sha256=package["sha256"], bytes=package["bytes"])
                for name, kind in (("assigned-package", "package"), ("B05-installed-candidate", "installed"))]
    summary = dict(schema=1, round=plan["round"], host=host, plan_sha256=stamp, os=original["system"],
                   release=original["release"], arch=original["arch"], kernel=original["system"] + " " + original["release"],
                   boot_ids=bundle.json("evidence/interruption.json").get("boot_ids", [original["boot"]]),
                   login_uid=original["uid"], started=installed["started"],
                   ended=utc_text(utc_now()), profile_sha256=None, setup_sha256=bundle.files["evidence/preflight.json"]["sha256"],
                   product_commit=plan["product_commit"], suite_commit=plan["suite_commit"], tools=preflight["tools"],
                   packages=packages, cleanup="retained", retained=[Path(case_path(current["key"])).stem, "package-" + transaction])
    atomic_json(bundle.root / "host.json", host_record(summary, plan, host, stamp))
    publish_manifest(bundle.root, plan["round"], host, stamp)
