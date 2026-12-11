"""Strict evidence primitives and the version-one round plan contract."""

from datetime import datetime
from pathlib import PurePosixPath
import re


SUITES = {"build", "smoke", "file", "storage", "regression", "platform"}
CLEANUP = {"clean", "retained", "unknown", "not-needed"}
STATUSES = ("PASS", "FAIL", "BLOCKED", "MISSING", "INVALID")


def fields(value, names):
    if not isinstance(value, dict) or set(value) != set(names.split()):
        raise ValueError("record fields differ from the version-one contract")
    return value


def text(value):
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ValueError("require a nonempty string without NUL")
    value.encode("utf-8", errors="strict")
    return value


def integer(value, minimum=0):
    if type(value) is not int or value < minimum:
        raise ValueError("require an integer within the specified range")
    return value


def digest(value, git=False):
    widths = (40, 64) if git else (64,)
    if not isinstance(value, str) or len(value) not in widths or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError("invalid lowercase digest")
    return value


def timestamp(value):
    if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", value):
        raise ValueError("require an RFC 3339 UTC timestamp ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("invalid UTC date or time") from error


def slug(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", value):
        raise ValueError("invalid lower-case ASCII dimension")
    return value


def sequence(value, validate, unique=False):
    if not isinstance(value, list):
        raise ValueError("require an array")
    for item in value:
        validate(item)
    if unique and len(value) != len(set(value)):
        raise ValueError("duplicate array member")
    return value


def evidence_path(value):
    text(value)
    path = PurePosixPath(value)
    if path.is_absolute() or "\\" in value or any(part in ("", ".", "..") for part in value.split("/")):
        raise ValueError("unsafe evidence path")
    return value


def case_key(value):
    text(value)
    parts = value.split("/")
    if len(parts) != 11 or not re.fullmatch(r"[A-Z][A-Z0-9]*[0-9]{2}", parts[1]):
        raise ValueError("invalid case identity or dimension count")
    for part in parts[:1] + parts[2:]:
        slug(part)
    return parts


def schema(value):
    if type(value) is not int or value != 1:
        raise ValueError("unsupported evidence schema")


def plan_row(value):
    fields(value, "key id host suite recipe_sha256 requires assertions")
    parts = case_key(value["key"])
    text(value["suite"])
    if parts[:2] != [value["host"], value["id"]] or value["suite"] not in SUITES:
        raise ValueError("case key differs from its catalog identity")
    digest(value["recipe_sha256"])
    sequence(value["requires"], case_key, unique=True)
    sequence(value["assertions"], slug, unique=True)
    if not value["assertions"]:
        raise ValueError("empty assertion selection")
    return value


def round_plan(value):
    names = "schema round created deadline product_commit product_tree suite_commit inventory_sha256 fixtures_sha256 hosts plan"
    if isinstance(value, dict) and "baseline_sha256" in value:
        names += " baseline_sha256"
        digest(value["baseline_sha256"])
    if isinstance(value, dict) and type(value.get("schema")) is int and value["schema"] == 2:
        names += " candidate_sha256"
        fields(value, names)
        digest(value["candidate_sha256"])
    else:
        fields(value, names)
        schema(value["schema"])
    text(value["round"])
    if timestamp(value["deadline"]) <= timestamp(value["created"]):
        raise ValueError("round deadline must follow its creation")
    for name in ("product_commit", "product_tree", "suite_commit"):
        digest(value[name], git=True)
    for name in ("inventory_sha256", "fixtures_sha256"):
        digest(value[name])
    sequence(value["hosts"], slug, unique=True)
    sequence(value["plan"], plan_row)
    if not value["hosts"] or not value["plan"] or value["hosts"] != sorted(value["hosts"]):
        raise ValueError("require a nonempty plan with ordered hosts")
    rows = {row["key"]: row for row in value["plan"]}
    if len(rows) != len(value["plan"]):
        raise ValueError("duplicate planned case key")
    if any(row["host"] not in value["hosts"] for row in rows.values()):
        raise ValueError("unplanned case host")
    if list(rows) != sorted(rows):
        raise ValueError("case plan is not in canonical order")
    complete = set()
    for start in rows:
        pending = [(start, False)]
        active = set()
        while pending:
            key, leaving = pending.pop()
            if key not in rows:
                raise ValueError("missing planned dependency")
            if leaving:
                active.remove(key)
                complete.add(key)
                continue
            if key in active:
                raise ValueError("cyclic planned dependency")
            if key in complete:
                continue
            active.add(key)
            pending.append((key, True))
            for required in reversed(rows[key]["requires"]):
                if required in rows and rows[required]["host"] != rows[key]["host"]:
                    raise ValueError("cross-host execution dependency")
                pending.append((required, False))
    return value
