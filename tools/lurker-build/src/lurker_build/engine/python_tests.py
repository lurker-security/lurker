"""Record every discovered product script test and its native outcome for B03."""

import argparse
import os
from pathlib import Path
import re
import sys
import time
import unittest

from lurker_build.common.recipes import script_test_directories
from lurker_build.common.records import atomic_json, read_json


def flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item.id()


class RecordingResult(unittest.TextTestResult):
    def __init__(self, *args, output, planned, allowed, **kwargs):
        super().__init__(*args, **kwargs)
        self.output, self.planned, self.allowed = output, planned, set(allowed)
        self.records, self.active, self.beginning = [], None, None
        self.publish(False)

    def publish(self, complete):
        outcomes = [record["outcome"] for record in self.records]
        observed = [record["id"] for record in self.records]
        valid = len(observed) == len(set(observed)) and sorted(observed) == sorted(self.planned)
        skipped = sorted([record["id"] for record in self.records if record["outcome"] == "SKIP"] +
                         [item["id"] for record in self.records for item in record["subtests"] if item["outcome"] == "SKIP"])
        value = {"schema": 1, "complete": bool(self.planned) and complete and valid and self.active is None,
                 "discovered": len(self.planned),
                 "executed": sum(record['outcome'] != 'SKIP' and 'fixture' not in record for record in self.records),
                 "passed": outcomes.count("PASS"), "failed": sum(outcomes.count(status) for status in ("FAIL", "ERROR", "XFAIL", "XPASS")),
                 "skipped": len(skipped), "unexpected_skips": sorted(set(skipped) - self.allowed),
                 "active": self.active["id"] if self.active is not None else None, "tests": self.records}
        atomic_json(self.output, value)
        return value

    def startTest(self, test):
        super().startTest(test)
        self.beginning = time.monotonic()
        self.active = {"id": test.id(), "outcome": None, "duration_ms": 0, "reason": "", "subtests": []}
        self.publish(False)

    def stopTest(self, test):
        self.active["duration_ms"] = max(0, int((time.monotonic() - self.beginning) * 1000))
        if self.active["outcome"] is None:
            if self.active["subtests"] and all(item["outcome"] in {"PASS", "SKIP"} for item in self.active["subtests"]):
                self.active.update(outcome="PARTIAL", reason="One or more subtests skipped.")
            else:
                self.active.update(outcome="ERROR", reason="Test ended without an outcome.")
        self.records.append(self.active)
        self.active = None
        self.publish(False)
        super().stopTest(test)

    def addSuccess(self, test):
        self.active["outcome"] = "PASS"
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.active.update(outcome="FAIL", reason=self._exc_info_to_string(error, test))
        super().addFailure(test, error)

    def addError(self, test, error):
        if self.active is None:
            reason = self._exc_info_to_string(error, test)
            if not self.unstarted_fixture(test, 'ERROR', reason):
                self.records.append({"id": test.id(), "outcome": "ERROR", "duration_ms": 0,
                                     "reason": reason, "subtests": []})
        else:
            self.active.update(outcome="ERROR", reason=self._exc_info_to_string(error, test))
        super().addError(test, error)

    def addSkip(self, test, reason):
        if self.active is None:
            if not self.unstarted_fixture(test, 'SKIP', reason):
                self.records.append({"id": test.id(), "outcome": "SKIP", "duration_ms": 0, "reason": reason, "subtests": []})
        else:
            if test.id() != self.active["id"]:
                self.active["subtests"].append({"id": test.id(), "outcome": "SKIP", "reason": reason})
            else:
                self.active.update(outcome="SKIP", reason=reason)
        super().addSkip(test, reason)

    def unstarted_fixture(self, test, outcome, reason):
        """Keep every discovered test affected by a failed or skipped setup visible."""
        match = re.fullmatch(r'(?:setUpClass|setUpModule) \(([^()\r\n]+)\)', test.id())
        if match is None:
            return False
        recorded = {record['id'] for record in self.records}
        affected = [name for name in self.planned if name.startswith(match[1] + '.') and name not in recorded]
        if not affected:
            return False
        self.records.extend({'id': name, 'outcome': outcome, 'duration_ms': 0, 'reason': reason,
                             'subtests': [], 'fixture': test.id()} for name in affected)
        self.publish(False)
        return True

    def addExpectedFailure(self, test, error):
        self.active.update(outcome="XFAIL", reason=self._exc_info_to_string(error, test))
        super().addExpectedFailure(test, error)

    def addUnexpectedSuccess(self, test):
        self.active.update(outcome="XPASS", reason="Unexpected success.")
        super().addUnexpectedSuccess(test)

    def addSubTest(self, test, subtest, error):
        status = "PASS" if error is None else "FAIL"
        self.active["subtests"].append({"id": subtest.id(), "outcome": status})
        if error is not None:
            self.active.update(outcome="FAIL", reason=self._exc_info_to_string(error, test))
        super().addSubTest(test, subtest, error)


def run(source, output, allowed_skips):
    if Path(output).is_symlink():
        raise ValueError("script test output cannot be a symbolic link")
    source, output = Path(source).resolve(), Path(output).resolve()
    if output.is_relative_to(source):
        raise ValueError("script test output must be outside the product checkout")
    if output.exists() or output.is_symlink():
        raise ValueError("script test record already exists")
    previous = Path.cwd()
    os.chdir(source)
    original_path = sys.path.copy()
    if not (source / "tools/lurker-build").exists():
        # Earlier product script tests use the package shipped in that checkout.
        sys.path.append(str(source / "tools/common/src"))
    try:
        suite = unittest.TestSuite()
        for directory in script_test_directories(source):
            suite.addTests(unittest.TestLoader().discover(str(directory), pattern="test*.py"))
        planned = list(flatten(suite))
        def factory(*args, **kwargs):
            return RecordingResult(*args, output=output, planned=planned, allowed=allowed_skips, **kwargs)
        runner = unittest.TextTestRunner(verbosity=2, resultclass=factory)
        result = runner.run(suite)
        record = result.publish(True)
        return 0 if record["complete"] and record['executed'] > 0 and not record["failed"] and not record["unexpected_skips"] else 1
    finally:
        sys.path[:] = original_path
        os.chdir(previous)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--skip-file", type=Path, required=True)
    args = parser.parse_args(argv)
    allowed = read_json(args.skip_file)
    if not isinstance(allowed, list) or not all(isinstance(name, str) for name in allowed):
        raise ValueError("skip file must contain frozen test IDs")
    return run(args.source, args.output, allowed)


if __name__ == "__main__":
    raise SystemExit(main())
