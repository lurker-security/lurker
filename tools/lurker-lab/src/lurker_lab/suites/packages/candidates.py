"""Record the identity of a verified native package for another test run."""

import hashlib
from pathlib import Path

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.bsd.bsd_retained_candidate import retained_bsd_package
from lurker_lab.suites.bundles import load_json, regular_bytes, verify_bundle
from lurker_lab.suites.classification import classify_host
from .gentoo_retained_candidate import retained_gentoo_package
from lurker_lab.suites.linux.linux_retained_candidate import retained_linux_package
from .pkg_retained_candidate import retained_pkg_package
from lurker_lab.suites.schema import digest, evidence_path, fields, integer, schema, slug, text


NATIVE_FIELDS = (
    "architecture", "distribution", "glibc_floor", "abi", "altabi", "system",
    "osreldate", "release", "dependencies", "source_commit", "pkgtools_version", "wantlibs", "native", "dmg_inputs",
)


def package_record(record):
    fields(record, "schema host os release arch round plan_sha256 product_commit product_tree "
                   "suite_commit profile_sha256 path sha256 bytes version files native")
    schema(record["schema"])
    slug(record["host"])
    for name in ("os", "release", "arch", "round", "version"):
        text(record[name])
    for name in ("product_commit", "product_tree", "suite_commit"):
        digest(record[name], git=True)
    for name in ("sha256", "plan_sha256", "profile_sha256"):
        digest(record[name])
    integer(record["bytes"], 1)
    path = evidence_path(record["path"])
    if not path.startswith("evidence/"):
        raise ValueError("candidate package must come from the producing host's evidence")
    if not isinstance(record["files"], dict) or not record["files"]:
        raise ValueError("candidate package lacks an installed file manifest")
    if not isinstance(record["native"], dict) or not record["native"].keys() <= set(NATIVE_FIELDS):
        raise ValueError("invalid candidate package metadata")
    return record


def record_installed_package(case, identity, profile_sha256, state):
    """Bind the saved package to the successful native installation."""
    candidate, installed = state["candidate"], state["installed"]
    if candidate["sha256"] != installed["sha256"] or candidate["files"] != installed["files"]:
        raise ValueError("verified installation differs from the saved package")
    path = Path(candidate["path"]).relative_to(case.result_root).as_posix()
    plan = case.plan
    native = {name: candidate[name] for name in NATIVE_FIELDS if name in candidate}
    if identity.system == "Darwin":
        native["dmg_inputs"] = state["staged"]["inputs"]
    record = package_record({
        "schema": 1, "host": identity.host_id, "os": identity.system,
        "release": identity.release, "arch": identity.arch, "round": plan["round"],
        "plan_sha256": case.plan_sha256, "product_commit": plan["product_commit"],
        "product_tree": plan["product_tree"], "suite_commit": plan["suite_commit"],
        "profile_sha256": profile_sha256, "path": path, "sha256": candidate["sha256"],
        "bytes": candidate["bytes"], "version": candidate["version"], "files": installed["files"],
        "native": native,
    })
    case.add_evidence("reusable-package", record)


def producing_packages(root, revision, *, skip_unavailable=False):
    from lurker_lab.suites.frozen import verify_archive
    from lurker_lab.suites.snapshots import snapshot_record

    root = Path(root)
    integer(revision, 1)
    plan_inputs = verify_archive(root)
    snapshot = load_json(regular_bytes(root, f"reports/{revision}/snapshot.json"))
    if snapshot["revision"] != revision:
        raise ValueError("candidate source snapshot revision differs")
    plan, plan_sha = plan_inputs["plan"], plan_inputs["plan_sha256"]
    snapshot_record(snapshot, plan, plan_sha)
    build_hosts = {row["host"] for row in plan["plan"] if row["id"] == "B05"}
    packages = {}
    for item in snapshot["inputs"]:
        if item["transfer"] != "verified" or item["host"] not in build_hosts:
            continue
        name, manifest = item["host"], item["manifest_sha256"]
        try:
            bundle = verify_bundle(root / "hosts" / name / manifest, plan["round"], name, plan_sha, manifest)
            host = classify_host(plan, plan_sha, name, bundle, plan_inputs["catalog"]["recipes"], snapshot["cutoff"])
            package = producing_package(host, bundle, plan["product_tree"])
        except (OSError, ValueError, KeyError, TypeError) as error:
            if not skip_unavailable:
                raise
            package = {"problem": str(error)}
        if package is not None:
            packages[name] = package
    return {"schema": 1, "revision": revision, "packages": packages}


def producing_package(host, bundle, tree):
    passed = {case.key.split("/")[1]: case for case in host.cases if case.status == "PASS"}
    if not {"B04", "B05"} <= passed.keys():
        return None
    install = passed["B05"].observation
    links = [name for name in install["evidence"] if name.endswith("-reusable-package.json")]
    if len(links) > 1:
        raise ValueError("installation references multiple reusable packages")
    inventory = host.inventory
    if links:
        package = bundle.json(links[0])
    else:
        package = (retained_gentoo_package(bundle, install, inventory, tree)
                   or retained_linux_package(bundle, install, inventory, tree)
                   or retained_pkg_package(bundle, install, inventory, tree)
                   or retained_bsd_package(bundle, passed["B04"].observation, install, inventory, tree))
    if package is None:
        return None
    package_record(package)
    for name in ("host", "os", "release", "arch", "round", "plan_sha256", "profile_sha256",
                 "product_commit", "suite_commit"):
        if package[name] != inventory[name]:
            raise ValueError("reusable package differs from its producing host record")
    if package["product_tree"] != tree:
        raise ValueError("reusable package differs from its producing source tree")
    file = bundle.files[package["path"]]
    if (package["sha256"] != install["artifact_sha256"] or file["sha256"] != package["sha256"]
            or file["bytes"] != package["bytes"]):
        raise ValueError("reusable package differs from its installation receipt")
    return {"package": package, "host_manifest_sha256": bundle.manifest_sha256,
            "install_receipt_sha256": passed["B05"].receipt_sha256}


def publish_candidates(root, revision):
    """Publish a manifest alongside the round that owns the package files."""
    value = producing_packages(root, revision, skip_unavailable=True)
    value["packages"] = {host: entry for host, entry in value["packages"].items() if "package" in entry}
    if not value["packages"]:
        return None
    target = Path(root) / f"candidates-{revision}.json"
    if target.exists() or target.is_symlink():
        if load_json(regular_bytes(root, target.name)) != value:
            raise ValueError("published candidate manifest differs from verified evidence")
    else:
        atomic_json(target, value)
    return target


def load_candidates(path, *, skip_unavailable=False):
    path = Path(path)
    record = load_json(regular_bytes(path.parent, path.name))
    fields(record, "schema revision packages")
    schema(record["schema"])
    if not isinstance(record["packages"], dict):
        raise ValueError("candidate manifest needs a target map")
    for host, entry in record["packages"].items():
        slug(host)
        fields(entry, "package host_manifest_sha256 install_receipt_sha256")
        package_record(entry["package"])
        digest(entry["host_manifest_sha256"])
        digest(entry["install_receipt_sha256"])
    actual = producing_packages(path.parent, record["revision"], skip_unavailable=skip_unavailable)
    if skip_unavailable:
        entries = {}
        for host, entry in record["packages"].items():
            verified = actual["packages"].get(host)
            if entry == verified:
                entries[host] = entry
            else:
                problem = (verified or {}).get("problem", "candidate differs from the producing run's verified evidence")
                entries[host] = {"problem": problem}
        return record | {"packages": entries}
    if record != actual:
        raise ValueError("candidate manifest differs from the producing run's verified evidence")
    return record


def candidate_bytes(root, host, entry):
    origin = digest(entry["host_manifest_sha256"])
    package = entry["package"]
    data = regular_bytes(root, f"hosts/{slug(host)}/{origin}/{package['path']}")
    if len(data) != package["bytes"] or hashlib.sha256(data).hexdigest() != package["sha256"]:
        raise ValueError("candidate package bytes differ from the selected digest")
    return data


def candidate_inputs(selection, plan, files):
    """Validate the new round's candidate and its package inputs."""
    fields(selection, "schema suites cases lockfile_sha256 hosts")
    schema(selection["schema"])
    for key in ("suites", "cases"):
        if not isinstance(selection[key], list) or any(not isinstance(value, str) or not value for value in selection[key]):
            raise ValueError("invalid candidate case selection")
    if not selection["suites"]:
        raise ValueError("candidate selection needs a test suite")
    digest(selection["lockfile_sha256"])
    if set(selection["hosts"]) != set(plan["hosts"]):
        raise ValueError("candidate manifest differs from the round's selected hosts")
    names = set()
    for host, entry in selection["hosts"].items():
        if set(entry) == {"problem"}:
            text(entry["problem"])
            continue
        fields(entry, "package host_manifest_sha256 install_receipt_sha256")
        for name in ("host_manifest_sha256", "install_receipt_sha256"):
            digest(entry[name])
        package = package_record(entry["package"])
        if (host, plan["product_commit"], plan["product_tree"]) != (
                package["host"], package["product_commit"], package["product_tree"]):
            raise ValueError("candidate package differs from the planned product or target")
        name = candidate_input_path(host, package)
        data = files[name]
        if len(data) != package["bytes"] or hashlib.sha256(data).hexdigest() != package["sha256"]:
            raise ValueError("candidate package differs from the frozen digest")
        names.add(name)
    if names != {name for name in files if name.startswith("candidates/")}:
        raise ValueError("unplanned native package in candidate inputs")
    return selection


def candidate_input_path(host, package):
    return "candidates/" + slug(host) + "/" + Path(evidence_path(package["path"])).name
