"""Run the fixed local coordinator fixtures and publish their private evidence."""

import argparse
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import tempfile
import unittest

from lurker_lab.common.records import atomic_bytes, atomic_json, json_bytes, sha256_file
from lurker_lab.common.source import private_directory
from lurker_lab.suites.control_evidence import CONTROLS, observation
from lurker_lab.suites.reports.full_report import publish_full_report


def execute(name):
    source = Path(__file__).with_name(name.split(".")[0] + ".py")
    stamp = sha256_file(source)
    suite = unittest.TestLoader().loadTestsFromName(name)
    if [case.id() for case in suite] != [name]:
        raise ValueError("unknown coordinator check " + name)
    case, = suite
    output = StringIO()
    with redirect_stdout(output), redirect_stderr(output):
        result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    if hasattr(case, "control_trace"):
        output.write(json_bytes(case.control_trace).decode("utf-8"))
    if stamp != sha256_file(source):
        raise ValueError("coordinator check changed during execution")
    return json_bytes({"name": name, "source_sha256": stamp, "executed": result.testsRun,
                       "failures": len(result.failures) + len(result.unexpectedSuccesses),
                       "errors": len(result.errors), "skipped": len(result.skipped) + len(result.expectedFailures),
                       "output": output.getvalue()})


def run(output):
    output = private_directory(output)
    traces = Path(tempfile.mkdtemp(prefix="controls-", dir=private_directory(output / "control-evidence")))
    records = {}
    statuses = set()
    for check, names in CONTROLS.items():
        for name in names:
            if name in records:
                continue
            data = execute(name)
            stamp = sha256(data).hexdigest()
            atomic_bytes(traces / (stamp + ".json"), data)
            records[name] = {"name": name, "sha256": stamp}
        packet = {"format": "coordinator-v2", "check": check, "observations": [records[name] for name in names]}
        result = observation(output, check, traces.name, packet)
        atomic_json(output / "supplemental" / check / "coordinator" / (traces.name + ".json"), packet)
        statuses.add(result["status"])
        print(check, result["status"], flush=True)
    page = publish_full_report([output])
    before = sha256_file(page)
    if sha256_file(publish_full_report([output])) != before:
        raise ValueError("offline control report differs on replay")
    print(page, before)
    return 1 if "FAIL" in statuses else 0 if statuses == {"PASS"} else 2


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", type=Path, required=True)
    os.umask(0o077)
    raise SystemExit(run(parser.parse_args().output_root))
