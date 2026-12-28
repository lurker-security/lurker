"""Read Cargo artifact messages and stable libtest counts without inferring results."""

from pathlib import Path
import re

from lurker_build.common.records import load_json


MANIFESTS = {"lurker/crates/lurker-core/Cargo.toml": "lurker-core", "lurker/crates/lurker-cli/Cargo.toml": "lurker-cli",
             "lurker/crates/lurker-helper/Cargo.toml": "lurker-helper", "lurker/crates/lurker-desktop/Cargo.toml": "lurker-desktop"}
SUMMARY = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out;")
RUNNING = re.compile(r"^\s*Running\s+.+?\s+\((.+)\)\s*$")


def artifacts(data, source):
    """Cargo JSON format: https://doc.rust-lang.org/cargo/reference/external-tools.html"""
    source = Path(source).resolve()
    records, finished, errors = [], [], []
    for line in data.decode("utf-8", errors="strict").splitlines():
        if not line.startswith("{"):
            continue
        try:
            item = load_json(line.encode())
        except ValueError:
            # Cargo does not control JSON-like output from procedural macros.
            continue
        if not isinstance(item, dict):
            continue
        if item.get("reason") == "build-finished":
            finished.append(item.get("success"))
        elif item.get("reason") == "compiler-artifact":
            try:
                manifest = Path(item["manifest_path"]).resolve()
                relative = manifest.relative_to(source).as_posix()
            except (KeyError, TypeError, ValueError):
                continue
            if relative not in MANIFESTS:
                continue
            try:
                if not isinstance(item["package_id"], str) or not item["package_id"]:
                    raise ValueError("missing Cargo package identity")
                target = item["target"]
                if not isinstance(target["kind"], list) or not all(isinstance(kind, str) for kind in target["kind"]):
                    raise ValueError("invalid Cargo target kind")
                if type(item["fresh"]) is not bool or type(item["profile"]["test"]) is not bool:
                    raise ValueError("invalid Cargo profile flags")
                if item["executable"] is not None and not isinstance(item["executable"], str):
                    raise ValueError("invalid Cargo executable path")
                if not isinstance(target["name"], str) or not target["name"]:
                    raise ValueError("invalid Cargo target name")
                if not isinstance(item["filenames"], list) or not all(isinstance(name, str) and Path(name).is_absolute() for name in item["filenames"]):
                    raise ValueError("invalid Cargo artifact filenames")
                records.append({"member": MANIFESTS[relative], "package_id": item["package_id"],
                                "manifest": str(manifest), "target": target["name"], "kind": target["kind"],
                                "test": item["profile"]["test"], "fresh": item["fresh"],
                                "executable": item["executable"], "files": item["filenames"]})
            except (KeyError, TypeError, ValueError) as error:
                errors.append(str(error))
    members = sorted({record["member"] for record in records if set(record["kind"]) & {"lib", "rlib", "bin"}})
    return {"members": members, "artifacts": records, "build_finished": finished,
            "complete": len(finished) == 1 and finished[0] is True and not errors, "errors": errors}


def tests(data, source):
    build = artifacts(data, source)
    expected = {record["executable"] for record in build["artifacts"] if record["test"] and record["executable"]}
    programs, errors, current = [], [], None
    for line in data.decode("utf-8", errors="strict").splitlines():
        running = RUNNING.match(line)
        doctest = re.fullmatch(r"\s*Doc-tests\s+(\S+)\s*", line)
        if running or doctest:
            if current is not None:
                errors.append("test program ended without a libtest summary")
            current = {"binary": running[1] if running else None, "doctest": doctest[1] if doctest else None,
                       "declared": None}
            if running and running[1] not in expected:
                errors.append("executed test binary has no matching Cargo artifact")
            continue
        count = re.fullmatch(r"running (\d+) tests?", line)
        if count and current is not None:
            if current["declared"] is not None:
                errors.append("duplicate test discovery count")
            current["declared"] = int(count[1])
        summary = SUMMARY.match(line)
        if summary:
            if current is None:
                errors.append("libtest summary has no identified native program")
                continue
            values = list(map(int, summary.groups()[1:]))
            current.update(zip(("passed", "failed", "ignored", "measured", "filtered"), values))
            current["status"] = summary[1]
            if current["declared"] != sum(values[:4]):
                errors.append("test discovery and summary counts differ")
            if (summary[1] == "ok") != (current["failed"] == 0):
                errors.append("libtest verdict contradicts its failure count")
            programs.append(current)
            current = None
    if current is not None:
        errors.append("last test program has no summary")
    binaries = [program["binary"] for program in programs if program["binary"] is not None]
    if set(binaries) != expected or len(binaries) != len(set(binaries)):
        errors.append("compiled and executed test binary inventories differ")
    return {"build": build, "programs": programs, "errors": errors,
            "executed": sum(program["passed"] + program["failed"] for program in programs),
            "failed": sum(program["failed"] for program in programs),
            "ignored": sum(program["ignored"] for program in programs),
            "complete": build["complete"] and bool(programs) and not errors}
