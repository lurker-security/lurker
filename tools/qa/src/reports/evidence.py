"""Project verified receipts into shareable logs and assertion data."""

import hashlib
import json
import re

from lurker_lab.common.records import json_bytes
from ..file_crypto.file_catalog import GPG_PACKET_TYPES
from ..planning.groups import case_group
from ..schema import CURRENT_PRODUCT_PRESENTATION, case_key
from .report_data import blocked_observation


def observed_value(value):
    """Publish scalar comparisons only. Keep output, paths and command input private."""
    if value is None or type(value) in (int, bool):
        return value
    return {"sha256": hashlib.sha256(json_bytes(value)).hexdigest()}


FILE_ERRORS = {
    "cms-library": "Lurker could not find a matching OpenSSL library.",
    "cms-envelope": "Lurker could not create the CMS envelope.",
    "cms-credential": "Lurker could not add the CMS passphrase.",
    "cms-encrypt": "CMS encryption failed.",
    "gnupg-packet-policy": "Lurker rejected the GnuPG packet types for this recipient change.",
}


def file_diagnosis(case, bundle, stem):
    step = case.first_step or ""
    if step == "refuse-before-prompt":
        actions = []
        for action in ("encrypt", "decrypt"):
            name = f"evidence/{stem}-{action}-prompt-order-terminal.json"
            if name in case.observation["evidence"]:
                record = bundle.json(name)
                if (isinstance(record, dict) and record.get("protocol_valid") is True
                        and record.get("status") == "completed" and isinstance(record.get("diagnostics"), dict)
                        and record["diagnostics"].get("prompt") is True):
                    actions.append(action)
        if actions:
            return "Lurker tried to read a passphrase for an existing output file (" + ", ".join(actions) + ")."
    if step == "unverified-metadata":
        name = f"evidence/{stem}-packet-types.json"
        if name in case.observation["evidence"]:
            packets = bundle.json(name)
            if isinstance(packets, list) and len(packets) <= 32 and all(
                    packet in (*GPG_PACKET_TYPES, "other") for packet in packets):
                return "GnuPG packet types (" + ", ".join(packets) + ")." if packets else "The packet list is empty."
    label = step.removesuffix("-exit")
    if label in {"encrypt", "encrypt-original", "encrypt-force", "passphrase-encrypt", "raw-key-encrypt",
                 "hex-key-encrypt", "add-recipient"}:
        name = f"evidence/{stem}-{label}-terminal.json"
        if name in case.observation["evidence"]:
            record = bundle.json(name)
            flags = record.get("diagnostics") if isinstance(record, dict) else None
            if isinstance(flags, dict):
                return next((message for key, message in FILE_ERRORS.items() if flags.get(key) is True), None)
    return None


def command_diagnosis(case, bundle, stem):
    from ..interfaces.product_errors import exited_during_prompts, valid_terms
    step = case.first_step or ""
    failure = f"evidence/{stem}-{step}-command-failure.json"
    if failure in case.observation["evidence"]:
        record = bundle.json(failure)
        if (isinstance(record, dict) and type(record.get("exit")) is int and record["exit"] != 0
                and record.get("error_terms") and valid_terms(record["error_terms"])):
            return "The command reported " + ", ".join(record["error_terms"]) + "."
    for suffix, source in (("-exit", "terminal"), ("-refused", "terminal"), ("-completed", "terminal"),
                           ("-terminal-protocol", "terminal"), ("-response-ok", "private-json")):
        if not step.endswith(suffix):
            continue
        name = f"evidence/{stem}-{step.removesuffix(suffix)}-{source}.json"
        if name in case.observation["evidence"]:
            result = bundle.json(name)
            if not isinstance(result, dict):
                return None
            messages = []
            if suffix in {"-terminal-protocol", "-completed"} and exited_during_prompts(result):
                if result["protocol_error"] == "authorization-prompt":
                    messages.append("The terminal check detected authorization text. The suite sent no reply.")
                    messages.append(f"The command exited with code {result['exit']}.")
                else:
                    when = "before the first reply" if result["prompts"] == 0 else "after two replies"
                    messages.append(f"The command exited with code {result['exit']} {when}.")
            elif result.get("protocol_valid") is not True:
                return None
            record = result.get("response") if source == "private-json" else result
            if isinstance(record, dict) and record.get("error_terms") and valid_terms(record["error_terms"]):
                messages.append("The command reported " + ", ".join(record["error_terms"]) + ".")
            return " ".join(messages) or None
    return None


def access_diagnosis(case, bundle, stem):
    if case.first_step not in {"directory-unrelated-access-denied", "bsd-unrelated-access-denied", "unrelated-access-denied"}:
        return None
    for label in ("directory-unrelated-observation", "bsd-unrelated-access-observation", "unrelated-credentials"):
        name = f"evidence/{stem}-{label}.json"
        if name not in case.observation["evidence"]:
            continue
        record = bundle.json(name)
        probe = record.get("observed") if isinstance(record, dict) else None
        results = probe.get("observations") if isinstance(probe, dict) else None
        if not isinstance(results, dict):
            return None
        modes = [mode for action, mode in (("open-page-read", "reading"), ("open-page-write", "writing"))
                 if type(results.get(action)) is int and results[action] == 0]
        if modes:
            return "The access check opened the test file for " + " and ".join(modes) + "."
    return None


def storage_diagnosis(case, bundle, stem, *, presentation_version=CURRENT_PRODUCT_PRESENTATION):
    receipt = case.observation
    step = case.first_step or ""
    if step.endswith("-mount-identified"):
        from ..interfaces.product_errors import valid_terms
        name = f"evidence/{stem}-{step.removesuffix('-identified')}-error.json"
        if name in receipt["evidence"]:
            record = bundle.json(name)
            problem = record.get("problem") if isinstance(record, dict) else None
            match = re.match(r"\[Errno ([1-9][0-9]{0,3})\] ([^:\r\n]+)", problem) if isinstance(problem, str) else None
            if match:
                number, reason = match.groups()
                if valid_terms([reason]):
                    return f"The mount check returned {reason} (errno {number})."
                return f"The mount check returned errno {number}."
    if "-original-" in step and step.endswith("-mount"):
        phase = step.partition("-original-")[0]
        name = f"evidence/{stem}-{phase}-mounted-incorrect-session-path.json"
        if name in receipt["evidence"]:
            volume = bundle.json(name)
            if (isinstance(volume, dict) and volume.get("auxiliary")
                    and volume.get("reported_mountpoint") == volume["auxiliary"] != volume.get("mountpoint")):
                return "The CLI listed the VeraCrypt auxiliary mount instead of the requested mount."
    if case.first_step == "fault-session-removed":
        log = f"logs/{stem}-fault-close-cli.txt"
        if (any(s["id"] == "fault-close-reported" and s.get("exit") == 1 and s.get("log") == log
                for s in receipt.get("steps", ()))
                and b"Managed folder control could not be verified; preserve its session." in bundle.read(log)):
            return "The CLI could not verify control of the folder and asked to keep the session."
    return rename_diagnosis(case, bundle, stem, presentation_version=presentation_version)


def directory_diagnosis(case, bundle, stem):
    receipt = case.observation
    if case.first_step == "fault-session-removed":
        name = f"evidence/{stem}-fault-busy.json"
        if name in receipt["evidence"]:
            record = bundle.json(name)
            if isinstance(record, dict) and record.get("session_preserved") is True:
                message = "The CLI reported a busy directory or an unmount failure. It kept the session."
                if receipt.get("cleanup") == "clean":
                    message += " The executor then verified release."
                return message
    if case.first_step == "wrong-native-resources-absent":
        name = f"evidence/{stem}-retired-session.json"
        if name in receipt["evidence"]:
            record = bundle.json(name)
            if (isinstance(record, dict) and record.get("mounted") is False
                    and type(record.get("processes")) is int and record["processes"] == 0):
                return "A session remained after the failed open. Both processes had stopped. The executor removed the session."
    if case.first_step != "database-integrity":
        return None
    error = receipt["steps"][-1]["observed"]
    if not isinstance(error, dict) or error.get("sqlite") != "SQLITE_CANTOPEN":
        return None
    message = "SQLite reported SQLITE_CANTOPEN after the vault reopened."
    sizes = []
    for label in ("commit", "readback"):
        name = f"evidence/{stem}-fault-sqlite-{label}.json"
        if name not in receipt["evidence"]:
            return message
        record = bundle.json(name)
        if label == "commit" and isinstance(record, dict):
            record = record.get("sizes")
        size = record.get("profile.sqlite-shm") if isinstance(record, dict) else None
        if type(size) is not int or not 0 <= size < 2**63:
            return message
        sizes.append(size)
    return message + f" The shared memory file had {sizes[0]} bytes at commit and {sizes[1]} bytes after reopen."


DESTINATION_CHECKS = {
    "lookup": "Looking up the new name",
    "open": "Opening the destination",
    "fstat-opened": "fstat on the newly opened destination",
    "pread": "pread on the destination",
    "stat-after-read": "Checking the new name after reading",
    "fstat-after-read": "fstat on the destination descriptor after reading",
    "close": "Closing the destination descriptor",
}


def rename_diagnosis(case, bundle, stem, *, presentation_version=CURRENT_PRODUCT_PRESENTATION):
    step = case.first_step or ""
    if not step.startswith("namespace-"):
        return None
    operation = step.removeprefix("namespace-").removeprefix("payload-")
    if operation not in ("rename-file", "move-file-between-parents"):
        return None
    labels = ("guardian-namespace", "mounted-namespace-observation", "namespace-payload-observation")
    if presentation_version >= 4:
        labels += ("veracrypt-namespace",)
    for label in labels:
        name = f"evidence/{stem}-{label}.json"
        if name not in case.observation["evidence"]:
            continue
        match bundle.json(name):
            case {"actions": [*_, last]} | {"receipt": {"actions": [*_, last]}}:
                if not isinstance(last, dict) or last.get("status") != "FAIL" or last.get("id") != operation:
                    continue
            case _:
                continue
        match last:
            case {"errno": number} if type(number) is int and 0 < number <= 4095:
                return f"The rename check returned errno {number}."
            case {"observation": {"operation": check, "rename_completed": True,
                                  "old_name_absent": True, "native_errno": number}}:
                if type(number) is int and 0 < number <= 4095:
                    if check == "read-renamed-file":
                        if presentation_version < 4:
                            return f"Rename succeeded. Reading the new name returned errno {number}."
                        stage = last["observation"].get("read_stage")
                        detail = DESTINATION_CHECKS.get(stage) if isinstance(stage, str) else None
                        return f"Rename succeeded. {detail or 'The destination check'} returned errno {number}."
                    if check == "stat-held-file":
                        if presentation_version < 4:
                            return f"Rename succeeded. fstat on the open file returned errno {number}."
                        return ("The rename and destination read succeeded. "
                                f"fstat on the original file descriptor returned errno {number}.")
            case {"observation": {"bytes_match": True, "before_rename": {"mtime_ns": before},
                                  "after_rename": {"mtime_ns": after}}}:
                if type(before) is int and type(after) is int and before != after:
                    return "The file contents matched after rename. The modification time changed."
    return None


def diagnosis(case, bundle, stem):
    receipt = case.observation
    if case.status == "NOT APPLICABLE":
        return case.detail
    if case.reason == "script-error":
        name = f"evidence/{stem}-script-error.json"
        if name in receipt["evidence"]:
            error = bundle.json(name)
            if (isinstance(error, dict) and type(error.get("line")) is int
                    and all(re.fullmatch(r"[a-zA-Z0-9_.-]{1,128}", str(error.get(k, "")))
                            for k in ("type", "file", "function"))):
                return f"{error['type']} in {error['file']} at line {error['line']} in {error['function']}"
    if case.status == "BLOCKED":
        return blocked_observation(bundle, receipt, stem)
    if case.status == "FAIL" and case_key(case.key)[1] in {"A02", "E06", "E07", "E08", "E09", "E10"}:
        detail = file_diagnosis(case, bundle, stem)
        if detail:
            return detail
    if case.status == "FAIL":
        detail = (command_diagnosis(case, bundle, stem) or access_diagnosis(case, bundle, stem)
                  or directory_diagnosis(case, bundle, stem))
        if detail:
            return detail
    return None


def case_files(case, bundle, files, *, presentation_version=CURRENT_PRODUCT_PRESENTATION):
    """Build a log only when a case receipt exists. Never fabricate missing evidence."""
    key = case.key
    stem = hashlib.sha256(key.encode()).hexdigest()
    row = case.public() | {"id": case_key(key)[1], "group": case_group(key),
                           "anchor": "case-" + stem, "log": None, "data": None, "images": [],
                           "duration_ms": None, "cleanup": None, "diagnosis": None}
    receipt = case.observation
    if receipt is None:
        return row

    row.update(log=f"logs/{stem}.txt", data=f"evidence/{stem}.json", duration_ms=receipt["duration_ms"],
               cleanup=receipt["cleanup"], diagnosis=diagnosis(case, bundle, stem))
    if presentation_version >= 3 and case.status == "FAIL" and not row["diagnosis"]:
        row["diagnosis"] = storage_diagnosis(case, bundle, stem, presentation_version=presentation_version)
    steps = []
    lines = [key, f"{case.status}   {case.reason}", (receipt["started"] or "No start") + " to " + receipt["ended"],
             f"Duration   {receipt['duration_ms']} ms", "Cleanup   " + receipt["cleanup"]]
    if row["diagnosis"]:
        lines.append(row["diagnosis"])
    lines.extend(("", "Status   Time (ms)   Exit   Check"))
    for item in receipt["steps"]:
        step = {name: item[name] for name in ("id", "status", "duration_ms", "exit")}
        step.update(expected=observed_value(item["expected"]), observed=observed_value(item["observed"]))
        if item["log"] is not None:
            step["source_log_sha256"] = bundle.files[item["log"]]["sha256"]
        steps.append(step)
        code = "-" if item["exit"] is None else str(item["exit"])
        lines.append(f"{item['status']:<7} {item['duration_ms']:>10} {code:>6}   {item['id']}")
        if item["status"] == "FAIL":
            for label in ("expected", "observed"):
                lines.append("  " + label.capitalize() + "   " + json.dumps(step[label], sort_keys=True))
    files[row["log"]] = ("\n".join(lines) + "\n").encode()
    identity = {name: receipt[name] for name in ("started", "ended", "artifact_sha256", "recipe_sha256")}
    files[row["data"]] = json_bytes(identity | row | {"steps": steps})
    return row
