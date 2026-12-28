"""Validate native observations before the collector assigns any verdict."""

from lurker_lab.common.assertions import canonical, evaluate
from .schema import (CLEANUP, digest, evidence_path, fields, integer, schema,
                     sequence, slug, text, timestamp)


REASONS = {"ok", "assertion", "timeout", "cleanup", "script-error", "setup", "device", "display", "dependency"}


def choice(value, allowed):
    text(value)
    if value not in allowed:
        raise ValueError("unknown evidence enumeration")


def times(started, ended):
    finish = timestamp(ended)
    if started is not None and timestamp(started) > finish:
        raise ValueError("observation ended before it started")


def step(value):
    fields(value, "id argv exit duration_ms expected observed status log")
    slug(value["id"])
    sequence(value["argv"], text)
    if value["exit"] is not None and type(value["exit"]) is not int:
        raise ValueError("operation exit must be an integer or null")
    integer(value["duration_ms"])
    canonical(value["expected"])
    canonical(value["observed"])
    choice(value["status"], {"PASS", "FAIL"})
    if value["log"] is not None:
        evidence_path(value["log"])
    return value


def receipt(value, planned, round_record, plan_sha256, assertions, *, exclusion=None):
    fields(value, "schema round host key plan_sha256 recipe_sha256 artifact_sha256 status reason started ended duration_ms steps cleanup evidence")
    schema(value["schema"])
    for name, expected in (("round", round_record["round"]), ("host", planned["host"]),
                           ("key", planned["key"]), ("plan_sha256", plan_sha256),
                           ("recipe_sha256", planned["recipe_sha256"])):
        if value[name] != expected:
            raise ValueError("receipt identity differs from its frozen plan: " + name)
    if value["artifact_sha256"] is not None:
        digest(value["artifact_sha256"])
    if exclusion is not None or value["status"] == "NOT RUN":
        from .planning.groups import case_group
        if exclusion is not None and (not case_group(planned["key"]).startswith("cli-") or not text(exclusion).strip()):
            raise ValueError("Invalid exclusion.")
        expected = ("NOT APPLICABLE", "configured") if exclusion is not None else ("NOT RUN", "round-aborted")
        if (round_record.get("schema") != 3 or (value["status"], value["reason"]) != expected
                or value["started"] is not None
                or integer(value["duration_ms"]) != 0 or value["steps"] != [] or value["evidence"] != []
                or value["cleanup"] != "not-needed" or value["artifact_sha256"] is not None):
            raise ValueError("Invalid receipt for an unstarted case.")
        timestamp(value["ended"])
        return value
    choice(value["status"], {"PASS", "FAIL", "BLOCKED"})
    choice(value["reason"], REASONS)
    choice(value["cleanup"], CLEANUP)
    times(value["started"], value["ended"])
    if value["started"] is None and value["status"] != "BLOCKED":
        raise ValueError("executed receipt lacks its start time")
    integer(value["duration_ms"])
    sequence(value["steps"], step)
    sequence(value["evidence"], evidence_path, unique=True)
    actual = [item["id"] for item in value["steps"]]
    expected = planned["assertions"]
    if [item["id"] for item in assertions] != expected or actual != expected[:len(actual)]:
        raise ValueError("receipt does not contain the ordered assertion prefix")
    results = [evaluate(assertion, observation) for assertion, observation in zip(assertions, value["steps"])]
    if "FAIL" in results[:-1]:
        raise ValueError("receipt continued past its first failed assertion")
    status, reason = value["status"], value["reason"]
    if status == "PASS":
        if reason != "ok" or actual != expected or "FAIL" in results:
            raise ValueError("PASS lacks all required passing assertions")
    elif status == "BLOCKED":
        if reason not in {"setup", "device", "display", "dependency"} or "FAIL" in results:
            raise ValueError("BLOCKED erased an executed failure or has no prerequisite reason")
        if not value["evidence"] and not (reason == "dependency" and planned["requires"]):
            raise ValueError("BLOCKED lacks prerequisite probe evidence or a planned dependency")
    elif reason == "assertion":
        if not results or results[-1] != "FAIL":
            raise ValueError("assertion failure lacks its failing observation")
    elif reason == "cleanup":
        if actual != expected or "FAIL" in results or value["cleanup"] not in {"unknown", "retained"}:
            raise ValueError("cleanup failure lacks passing assertions and unresolved cleanup")
    elif reason == "timeout":
        if not results or results[-1] != "FAIL":
            raise ValueError("timeout lacks the started operation's failed observation")
    elif reason == "script-error":
        if "FAIL" in results or not any(path.endswith('-script-error.json') for path in value["evidence"]):
            raise ValueError("script error lacks evidence or replaces a failed assertion")
    else:
        raise ValueError("FAIL has no execution failure reason")
    return value


def tool(value):
    fields(value, "name path version sha256")
    for name in ("name", "path", "version"):
        text(value[name])
    digest(value["sha256"])


def artifact(value):
    fields(value, "name kind sha256 bytes")
    text(value["name"])
    choice(value["kind"], {"package", "installed", "staged", "test", "source"})
    digest(value["sha256"])
    integer(value["bytes"])


def host_record(value, round_record, host, plan_sha256):
    fields(value, "schema round host plan_sha256 os release arch kernel boot_ids login_uid started ended profile_sha256 setup_sha256 product_commit suite_commit tools packages cleanup retained")
    schema(value["schema"])
    for name, expected in (("round", round_record["round"]), ("host", host),
                           ("plan_sha256", plan_sha256), ("product_commit", round_record["product_commit"]),
                           ("suite_commit", round_record["suite_commit"])):
        if value[name] != expected:
            raise ValueError("host identity differs from the frozen plan: " + name)
    for name in ("os", "release", "arch", "kernel"):
        text(value[name])
    sequence(value["boot_ids"], text, unique=True)
    if not value["boot_ids"]:
        raise ValueError("host inventory lacks a native boot identity")
    integer(value["login_uid"], 1)
    timestamp(value["started"])
    times(value["started"], value["ended"])
    if round_record["schema"] == 3:
        if value["profile_sha256"] is not None:
            raise ValueError("package QA cannot claim an installer profile")
    else:
        digest(value["profile_sha256"])
    digest(value["setup_sha256"])
    sequence(value["tools"], tool)
    sequence(value["packages"], artifact)
    for collection in (value["tools"], value["packages"]):
        names = [item["name"] for item in collection]
        if len(names) != len(set(names)):
            raise ValueError("duplicate native inventory name")
    choice(value["cleanup"], CLEANUP)
    sequence(value["retained"], text, unique=True)
    if value["retained"] and value["cleanup"] in {"clean", "not-needed"}:
        raise ValueError("host claims clean with retained resources")
    return value
