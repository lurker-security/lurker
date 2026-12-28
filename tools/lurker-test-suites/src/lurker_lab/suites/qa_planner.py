"""Prepare a complete installed-product round from local package files."""

from dataclasses import asdict
from datetime import timedelta
import hashlib
from pathlib import Path
import secrets
import tempfile

from lurker_lab.common.layout import prepare_layout, qa_base
from lurker_lab.common.assets import asset_path
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.packages import read_release, release_path
from lurker_lab.common.transport.collection_lock import collection_lock
from lurker_lab.common.records import json_bytes, load_json
from lurker_lab.common.source import package_tools, private_directory
from lurker_lab.common.version import tools_identity
from lurker_lab.suites.reports.baseline import freeze_baseline
from lurker_lab.common.commands import utc_now, utc_text
from .build_files import snapshot
from .fixtures import add_reader_bundle, qualification_fixtures
from .frozen import freeze_archive
from lurker_lab.suites.planning.experimental_filesystems import report_matrix
from lurker_lab.suites.planning.qa_catalog import assigned_catalog
from .openbsd.relink import release_inputs
from .planning.exclusions import load_exclusions
from .planning.selection_csv import read_selection
from .schema import CURRENT_PRODUCT_PRESENTATION
from lurker_lab.suites.storage.reader_seeds import BUNDLE_NAME
from lurker_lab.suites.planning.qualification_scope import PLATFORMS
from .worker_dependencies import include_renderer


def qa_tools(version):
    # The reader archive travels once, as a verified fixture on reader rounds.
    reader_bundle = "suites/payloads/" + BUNDLE_NAME
    return version | {"files": {path: stamp for path, stamp in version["files"].items()
                                if not path.startswith(("build/", "environment/")) and path != reader_bundle}}


def prepare_qa(site, build, *, version=None, pilot=None, suites=("all",), cases=(), selection=None, staging=None,
               build_files=None):
    hosts = sorted(site.hosts)
    if not hosts or not set(hosts).issubset(HOST_IDS):
        raise ValueError("package QA requires configured native targets")
    if pilot is None and hosts != sorted(HOST_IDS):
        raise ValueError("package QA requires all eleven configured targets")
    if selection is not None:
        if pilot is not None or cases or tuple(suites) != ("all",):
            raise ValueError("Use the selection CSV on its own.")
        cases = read_selection(selection)
        hosts = sorted({key.split("/", 1)[0] for key in cases})
        pilot = "all"
    if pilot is None and (tuple(suites) not in (("all",), ("cli",)) or cases):
        raise ValueError("partial selections require an explicit pilot")
    if pilot is not None and pilot != "all":
        if pilot not in hosts:
            raise ValueError("unknown pilot host")
        hosts = [pilot]
    if build_files is None:
        build_files = {}
    if not isinstance(build_files, dict) or not build_files.keys() <= set(hosts):
        raise ValueError("Specify build files only for the selected targets.")
    if build_files and pilot is None:
        pilot = "all"
    published = [name for name in hosts if name not in build_files]
    if published and build is None:
        raise ValueError("Choose a published build or a build file for " + ", ".join(published) + ".")
    host_records = {name: asdict(site.hosts[name]) for name in hosts}
    for record in host_records.values():
        record.update(devices=[], allow_reboot=False, allow_physical_device_tests=False, allow_hardware_stress_tests=False)
        record["roots"].pop("source_root", None)
    inventory = {"schema": 1, "site_sha256": site.sha256, "hosts": host_records}
    kind = "pilot" if pilot is not None else "qualification"
    if pilot is not None:
        inventory["selection"] = {"suites": list(suites), "cases": list(cases)}
    else:
        inventory["selection"] = {"suites": ["cli"]}
    if rules := load_exclusions(site):
        inventory["exclusions"] = rules
    catalog, rows = assigned_catalog(host_records, inventory.get("selection", {}), inventory.get("exclusions"))
    version = qa_tools(version or tools_identity("qa"))
    prepare_layout(site.roots)
    root = private_directory(qa_base(site))
    with tempfile.TemporaryDirectory(prefix=".qa-inputs-", dir=root) as temporary:
        work = Path(temporary)
        manual = work / "manual" if build_files else None
        release = None
        assignments, origins = {}, {}
        if published:
            release = release_path(site.roots["package_root"], build)
            if not release.is_dir():
                raise ValueError(f"unknown build {build}")
            assignments, origins = read_release(release, published)
        inventory.update(build=build if published else None, origins=origins)
        if manual:
            inventory["build_files"] = sorted(build_files)
            for name, path in build_files.items():
                assignments[name] = snapshot(name, path, manual)
        if "openbsd" in origins and "problem" not in assignments["openbsd"]:
            if proof := release_inputs(site.roots["build_root"], origins["openbsd"], assignments["openbsd"]):
                inventory["openbsd_relink"] = proof
        fixtures, inputs = qualification_fixtures()
        if any("reader_seed" in recipe["parameters"] for recipe in catalog["recipes"].values()):
            add_reader_bundle(fixtures, inputs, site.fixture_cache)
        labels = load_json(asset_path("_assets/report-labels.json").read_bytes())["procedures"]
        products = {a.get("product_commit") for a in assignments.values()}
        presentation = {"schema": CURRENT_PRODUCT_PRESENTATION, "kind": kind,
                        "platforms": {name: PLATFORMS[name] for name in hosts},
                        "labels": {row["id"]: labels[row["id"]] for row in rows},
                        "product_commit": next(iter(products)) if len(products) == 1 else None,
                        "matrix": {host: report_matrix(host) for host in hosts},
                        "limits": ["Experimental filesystem tests are disabled."]}
        if kind == "pilot":
            presentation["limits"].append("This pilot covers only the selected cases.")
        if manual:
            presentation["limits"].append("Operator-selected package files for " + ", ".join(sorted(build_files)) + ".")
        if kind == "qualification" and "selection" in inventory:
            presentation["limits"].append("This round covers only the CLI on all eleven hosts.")
        package_tools(work / "tools.zip", version)
        renderer = include_renderer(work / "tools.zip")
        template = asset_path("_assets/product-report.html.j2")
        inputs.update({"catalog.json": json_bytes(catalog), "fixtures.json": json_bytes(fixtures),
                       "inventory.json": json_bytes(inventory), "packages.json": json_bytes(assignments),
                       "presentation.json": json_bytes(presentation), "report.html.j2": template.read_bytes(),
                       "renderer.json": json_bytes(renderer), "tools.zip": work / "tools.zip",
                       "tools.json": json_bytes(version)})
        now = utc_now()
        prefix = "round" if kind == "qualification" else kind
        identifier = prefix + "-" + now.strftime("%Y%m%dT%H%M%SZ-") + secrets.token_hex(16)
        plan = {"schema": 3, "round": identifier, "created": utc_text(now),
                "deadline": utc_text(now + timedelta(hours=12)), "suite_commit": version["commit"],
                "product_commit": None, "product_tree": None, "hosts": hosts, "plan": rows}
        for name in ("inventory", "fixtures", "packages"):
            plan[name + "_sha256"] = hashlib.sha256(inputs[name + ".json"]).hexdigest()
        if site.baseline_snapshot is not None:
            inputs["baseline.json"] = json_bytes(freeze_baseline(site.baseline_snapshot))
            plan["baseline_sha256"] = hashlib.sha256(inputs["baseline.json"]).hexdigest()
        destination = (staging or root) / (prefix + "s") / identifier
        if release is None:
            freeze_archive(destination, plan, inputs, manual=manual)
            return destination
        # Serialize registration with expiry. Never recreate a deleted release.
        with collection_lock(release.parent, wait=True):
            if not release.is_dir() or release.is_symlink():
                raise ValueError("release expired during planning")
            pin = release / (".using-" + identifier)
            pin.touch(mode=0o600, exist_ok=False)
            try:
                freeze_archive(destination, plan, inputs, manual=manual)
            except Exception:
                pin.unlink(missing_ok=True)
                raise
    return destination
