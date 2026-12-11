"""Record the identity of a verified native package for another test run."""

from pathlib import Path

from .schema import digest, evidence_path, fields, integer, schema, slug, text


NATIVE_FIELDS = (
    "architecture", "distribution", "glibc_floor", "abi", "altabi", "system",
    "osreldate", "release", "dependencies", "source_commit", "pkgtools_version", "wantlibs", "native",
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
    record = package_record({
        "schema": 1, "host": identity.host_id, "os": identity.system,
        "release": identity.release, "arch": identity.arch, "round": plan["round"],
        "plan_sha256": case.plan_sha256, "product_commit": plan["product_commit"],
        "product_tree": plan["product_tree"], "suite_commit": plan["suite_commit"],
        "profile_sha256": profile_sha256, "path": path, "sha256": candidate["sha256"],
        "bytes": candidate["bytes"], "version": candidate["version"], "files": installed["files"],
        "native": {name: candidate[name] for name in NATIVE_FIELDS if name in candidate},
    })
    case.add_evidence("reusable-package", record)
