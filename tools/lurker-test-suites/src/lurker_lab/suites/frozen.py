"""Freeze the round's expectations before SSH and verify them on offline replay."""

import hashlib
import io
import os
from pathlib import Path
import shutil
import tempfile
import zipfile

from lurker_lab.common.packages import SUFFIX, target, validate_manifest
from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, sync_directory
from lurker_lab.common.source import SOURCE_REF, private_directory
from lurker_lab.common.assertions import validate_expected
from lurker_lab.suites.reports.baseline import baseline_record
from .bundles import EvidenceTimestampChanged, file_record, load_json, regular_bytes
from lurker_lab.suites.packages.candidates import candidate_inputs
from .build_files import check_name
from .fixtures import validate_lock
from .receipts import choice
from .schema import PRODUCT_PRESENTATIONS, digest, evidence_path, fields, integer, round_plan, schema, sequence, slug


REQUIRED = {"round.json", "catalog.json", "fixtures.json", "inventory.json", "profiles.json",
            "presentation.json", "report.html.j2", "source.bundle", "source.json", "tools.zip", "tools.json"}


def verify_tools(content, identity, renderer=None):
    fields(identity, "schema commit tree files")
    schema(identity["schema"])
    digest(identity["commit"], git=True)
    digest(identity["tree"], git=True)
    if not isinstance(identity["files"], dict) or not identity["files"]:
        raise ValueError("frozen tools lack their source inventory")
    for name, expected in identity["files"].items():
        evidence_path(name)
        digest(expected)
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        expected_names = ["lurker_lab/" + name for name in identity["files"]] + ["lurker_lab/_build.json"]
        if renderer is not None:
            if not isinstance(renderer, dict) or not {"jinja2/__init__.py", "markupsafe/__init__.py"} <= set(renderer):
                raise ValueError("incomplete frozen renderer inventory")
            for name, expected in renderer.items():
                evidence_path(name)
                if (not name.startswith(("jinja2/", "markupsafe/")) or not name.endswith((".py", "/LICENSE.txt"))
                        or hashlib.sha256(archive.read(name)).hexdigest() != digest(expected)):
                    raise ValueError("frozen renderer source mismatch")
                expected_names.append(name)
        if sorted(archive.namelist()) != sorted(set(expected_names)):
            raise ValueError("frozen tool ZIP differs from its source inventory")
        if load_json(archive.read("lurker_lab/_build.json")) != identity:
            raise ValueError("frozen tool ZIP has a different build identity")
        for name, expected in identity["files"].items():
            if hashlib.sha256(archive.read("lurker_lab/" + name)).hexdigest() != expected:
                raise ValueError("frozen tool ZIP source digest mismatch")


def verify_assignments(records, hosts):
    if not isinstance(records, dict) or sorted(records) != hosts:
        raise ValueError("incomplete QA package inventory")
    for host, item in records.items():
        if isinstance(item, dict) and item.keys() == {"problem"}:
            if host not in SUFFIX or not isinstance(item["problem"], str) or not item["problem"].strip():
                raise ValueError("invalid package problem")
            continue
        validate_manifest({"schema": 1, "packages": {host: item}}, frozen=True)
        if not target(host).items() <= item.items() or not item["path"].endswith(SUFFIX[host]):
            raise ValueError("unexpected package target")


def verify_archive(root):
    root = Path(root)
    lock = load_json(regular_bytes(root, "inputs.json"))
    fields(lock, "schema round files")
    schema(lock["schema"])
    sequence(lock["files"], file_record)
    names = [item["path"] for item in lock["files"]]
    source_inputs = {"source.bundle", "source.json", "profiles.json"}
    if names != sorted(set(names)) or not (REQUIRED - source_inputs).issubset(names) or "inputs.json" in names:
        raise ValueError("incomplete or ambiguous frozen round inputs")
    data = {}
    for item in lock["files"]:
        try:
            content = regular_bytes(root, item["path"])
        except EvidenceTimestampChanged:
            # This input has an expected digest. A second stable read must still match it.
            content = regular_bytes(root, item["path"])
        if len(content) != item["bytes"] or hashlib.sha256(content).hexdigest() != item["sha256"]:
            raise ValueError("frozen input bytes changed: " + item["path"])
        data[item["path"]] = content
    plan = round_plan(load_json(data["round.json"]))
    if plan["schema"] == 3:
        if "packages.json" not in data or (source_inputs | {"source-assets.json"}).intersection(data):
            raise ValueError("package rounds require package assignments and exclude source inputs")
    elif not source_inputs.issubset(data) or "packages.json" in data:
        raise ValueError("incomplete or ambiguous frozen round inputs")
    if plan["round"] != lock["round"]:
        raise ValueError("input lock differs from the planned round identity")
    for name, field in (("fixtures.json", "fixtures_sha256"), ("inventory.json", "inventory_sha256")):
        if hashlib.sha256(data[name]).hexdigest() != plan[field]:
            raise ValueError("frozen fixture or inventory differs from the round plan")
    if ("baseline.json" in data) != ("baseline_sha256" in plan):
        raise ValueError("baseline snapshot differs from the round plan")
    if "baseline.json" in data:
        if hashlib.sha256(data["baseline.json"]).hexdigest() != plan["baseline_sha256"]:
            raise ValueError("frozen baseline digest differs from the round plan")
        baseline_record(load_json(data["baseline.json"]))
    if ("candidate-inputs.json" in data) != ("candidate_sha256" in plan):
        raise ValueError("candidate inputs differ from the round plan")
    if "candidate_sha256" in plan:
        payload = data["candidate-inputs.json"]
        if hashlib.sha256(payload).hexdigest() != plan["candidate_sha256"]:
            raise ValueError("candidate inputs digest differs from the round plan")
        candidate_inputs(load_json(payload), plan, data)
    fixture_lock = validate_lock(load_json(data["fixtures.json"]), data)
    catalog = load_json(data["catalog.json"])
    fields(catalog, "schema kind recipes")
    schema(catalog["schema"])
    if not isinstance(catalog["recipes"], dict):
        raise ValueError("frozen catalog lacks its recipe inventory")
    for expected, recipe in catalog["recipes"].items():
        if digest(expected) != hashlib.sha256(json_bytes(recipe)).hexdigest():
            raise ValueError("frozen recipe differs from its catalog digest")
    if any(row["recipe_sha256"] not in catalog["recipes"] for row in plan["plan"]):
        raise ValueError("frozen plan lacks a required recipe")
    has_readers = any("reader_seed" in catalog["recipes"][row["recipe_sha256"]].get("parameters", {})
                      for row in plan["plan"])
    if has_readers != ("reader_seeds" in fixture_lock):
        raise ValueError("reader fixture lock differs from the planned reader cases")
    for row in plan["plan"]:
        recipe = catalog["recipes"][row["recipe_sha256"]]
        if recipe.get("operation") == "age-passphrase":
            expected = recipe["parameters"]["input"]
            actual = fixture_lock["payloads"].get(expected["name"])
            if actual is None or any(actual[name] != expected[name] for name in ("url", "bytes", "sha256")):
                raise ValueError("fixture lock differs from the recipe's predefined public input")
        choice(recipe["artifact_kind"], {"none", "package", "installed", "staged", "test", "source"})
        if not isinstance(recipe["assertions"], list):
            raise ValueError("recipe assertions must be an ordered array")
        for assertion in recipe["assertions"]:
            fields(assertion, "id comparison expected")
            slug(assertion["id"])
            validate_expected(assertion["comparison"], assertion["expected"])
        if [assertion["id"] for assertion in recipe["assertions"]] != row["assertions"]:
            raise ValueError("planned assertions differ from the frozen recipe")
    tools = load_json(data["tools.json"])
    try:
        verify_tools(data["tools.zip"], tools, load_json(data["renderer.json"]) if "renderer.json" in data else None)
    except (zipfile.BadZipFile, KeyError, RuntimeError, NotImplementedError) as error:
        raise ValueError("invalid frozen tool ZIP") from error
    if tools["commit"] != plan["suite_commit"]:
        raise ValueError("frozen tool or product revision differs from the plan")
    if plan["schema"] == 3:
        if catalog["kind"] != "qa" or hashlib.sha256(data["packages.json"]).hexdigest() != plan["packages_sha256"]:
            raise ValueError("QA package inventory differs from the round plan")
        packages = load_json(data["packages.json"])
        verify_assignments(packages, plan["hosts"])
        inventory = load_json(data["inventory.json"])
        if "build_files" in inventory:
            manual = inventory["build_files"]
            if (not isinstance(manual, list) or not manual or not all(isinstance(h, str) for h in manual)
                    or manual != sorted(set(manual)) or not isinstance(inventory.get("origins"), dict)
                    or not set(manual) <= packages.keys() or set(manual).intersection(inventory["origins"])
                    or load_json(data["presentation.json"])["kind"] != "pilot"):
                raise ValueError("invalid manual build file selection")
            for name in manual:
                item = packages[name]
                if "problem" in item or item["version"] is not None or item["product_commit"] is not None:
                    raise ValueError("manual package metadata must come from native inspection")
                check_name(name, item["path"].split("/")[1])
    else:
        source = load_json(data["source.json"])
        fields(source, "commit tree ref sha256 bytes")
        integer(source["bytes"])
        if source["ref"] != SOURCE_REF:
            raise ValueError("frozen product bundle has an unexpected source ref")
        if source["commit"] != plan["product_commit"] or source["tree"] != plan["product_tree"]:
            raise ValueError("frozen tool or product revision differs from the plan")
        if len(data["source.bundle"]) != source["bytes"] or hashlib.sha256(data["source.bundle"]).hexdigest() != source["sha256"]:
            raise ValueError("frozen product bundle differs from its source identity")
    presentation = load_json(data["presentation.json"])
    template = "_assets/report.html.j2"
    if presentation.get("schema") in PRODUCT_PRESENTATIONS:
        from .reports.report_data import presentation_record
        presentation_record(presentation, plan["hosts"])
        if plan["schema"] != 3 or set(presentation["labels"]) != {row["id"] for row in plan["plan"]}:
            raise ValueError("Product report labels differ from the plan")
        template = "_assets/product-report.html.j2"
    if hashlib.sha256(data["report.html.j2"]).hexdigest() != tools["files"][template]:
        raise ValueError("frozen template differs from the suite asset inventory")
    return {"plan": plan, "plan_sha256": hashlib.sha256(data["round.json"]).hexdigest(),
            "catalog": catalog, "presentation": presentation, "files": data}


def freeze_archive(root, plan, inputs, *, manual=None):
    round_plan(plan)
    if "round.json" in inputs or "inputs.json" in inputs:
        raise ValueError("the freezer owns the round manifest and input lock")
    root = Path(root)
    parent = private_directory(root.parent)
    if root.exists() or root.is_symlink():
        raise ValueError("round archive already exists")
    temporary = Path(tempfile.mkdtemp(prefix=".freeze-", dir=parent))
    try:
        all_inputs = dict(inputs, **{"round.json": json_bytes(plan)})
        records = []
        for name, content in sorted(all_inputs.items()):
            content = content.read_bytes() if isinstance(content, Path) else content
            if type(content) is not bytes:
                raise ValueError("frozen input must contain bytes or an explicit file Path")
            item = {"path": name, "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
            file_record(item)
            records.append(item)
            atomic_bytes(temporary / name, content)
        atomic_json(temporary / "inputs.json", {"schema": 1, "round": plan["round"], "files": records})
        verified = verify_archive(temporary)
        if manual is not None:
            # Package bytes are private per target. Only their assignments travel in the shared TAR.
            os.rename(manual, temporary / "manual")
            sync_directory(temporary / "manual")
            sync_directory(temporary)
        os.rename(temporary, root)
        descriptor = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        return verified
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)
