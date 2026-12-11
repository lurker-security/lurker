"""Native B01 and B02 adapters for a frozen, detached product checkout."""

from dataclasses import dataclass
import os
from pathlib import Path
import re

from lurker_lab.common.records import atomic_json, read_json, sha256_file
from . import cargo_observations
from .dragonfly_workspace import dragonfly_test_argv
from .freebsd_script_inputs import freebsd_script_inputs
from .openbsd_script_inputs import openbsd_script_inputs
from .schema import fields
from .script_test_tools import script_test_environment


@dataclass(frozen=True)
class BuildInputs:
    source: Path
    product: dict
    tools: dict
    environment: dict
    jobs: int
    tools_archive: Path | None = None
    tools_sha256: str | None = None
    native_providers: dict | None = None


def source_clean(case, inputs):
    if os.geteuid() == 0:
        case.block("setup", {"capability": "login-user-build", "observed_uid": 0})
    target = inputs.environment.get("CARGO_TARGET_DIR")
    if not target or Path(target).resolve().is_relative_to(inputs.source.resolve()):
        case.block("setup", {"capability": "isolated-cargo-target", "path": target})
    if inputs.source.is_symlink() or not (inputs.source / ".git").is_dir() or (inputs.source / ".git").is_symlink():
        case.add_evidence("source-layout", {"source": str(inputs.source), "independent_checkout": False})
        case.check("source-clean", False)
    values, operations = {}, []
    successful = True
    for label, arguments, expected_exit in (("commit", ["rev-parse", "--verify", "HEAD"], 0),
                                           ("tree", ["rev-parse", "HEAD^{tree}"], 0),
                                           ("head_ref", ["symbolic-ref", "--quiet", "HEAD"], 1),
                                           ("dirty", ["status", "--porcelain", "--untracked-files=all"], 0)):
        result = case.operation("source-" + label.replace("_", "-"), [inputs.tools["git"], "--no-optional-locks", "-C", str(inputs.source), *arguments],
                                inputs.source, inputs.environment, timeout_seconds=30)
        operations.append(result)
        values[label] = Path(result["log"]).read_text().strip()
        if result["status"] != "completed" or result["exit"] != expected_exit:
            successful = False
            break
    valid = (successful and len(operations) == 4
             and values == {"commit": inputs.product["commit"], "tree": inputs.product["tree"], "head_ref": "", "dirty": ""})
    case.add_evidence("source-identity", {"expected_commit": inputs.product["commit"], "expected_tree": inputs.product["tree"], "observed": values})
    last = operations[-1]
    case.check("source-clean", valid, argv=last["argv"], exit_value=last["exit"],
               duration_ms=sum(result["duration_ms"] for result in operations), log=last["published_log"])


def cargo_argv(inputs, action, selection=('--workspace',)):
    return [inputs.tools["cargo"], action, "--locked", *selection, "--message-format=json-render-diagnostics",
            "--color", "never", "--jobs", str(inputs.jobs)]


def workspace_check(case, inputs):
    source_clean(case, inputs)

    def compiler_target(result):
        data = Path(result["log"]).read_text()
        case.add_evidence("compiler", {"path": inputs.tools["rustc"], "sha256": sha256_file(inputs.tools["rustc"]),
                                       "version_output": data, "exit": result["exit"]})
        targets = re.findall(r"^host: (\S+)$", data, re.M)
        return targets[0] if result["exit"] == 0 and len(targets) == 1 else None

    case.command("compiler-target", [inputs.tools["rustc"], "-vV"], inputs.source, inputs.environment, observe=compiler_target)
    observed = {}

    def collect(result):
        observed.update(cargo_observations.artifacts(Path(result["log"]).read_bytes(), inputs.source))
        case.add_evidence("cargo-artifacts", observed)

    case.command("cargo-check-exit", cargo_argv(inputs, "check"), inputs.source, inputs.environment, collect=collect)
    case.check("compiler-artifacts-complete", observed["complete"])
    case.check("workspace-members", observed["members"])
    lock = sha256_file(inputs.source / "Cargo.lock")
    case.add_evidence("cargo-lockfile", {"path": str(inputs.source / "Cargo.lock"), "sha256": lock})
    case.check("lockfile-preserved", lock == case.recipe["parameters"]["lockfile_sha256"])


def workspace_tests(case, inputs):
    source_clean(case, inputs)
    exact = case.recipe['parameters'].get('exact_test')
    if exact:
        argv = cargo_argv(inputs, 'test', ('--package', 'lurker-cli', '--bin', 'lurker')) + [exact, '--', '--exact']
    else:
        argv = cargo_argv(inputs, 'test')
        if case.recipe['host'] == 'dragonflybsd':
            argv = dragonfly_test_argv(case, inputs, argv)
    observed = {}

    def collect(result):
        log = Path(result['log']).read_bytes()
        observed.update(cargo_observations.tests(log, inputs.source))
        if exact:
            expected_line = f'test {exact} ... ok'.encode()
            observed['bounded_close_control_observed'] = log.splitlines().count(expected_line) == 1
        case.add_evidence("cargo-test-programs", observed)

    case.command("cargo-test-exit", argv, inputs.source, inputs.environment, collect=collect)
    case.check("test-count", observed["executed"])
    case.check("test-records-complete", observed["complete"])
    case.check("test-failure-count", observed["failed"])
    if exact:
        case.check('bounded-close-control-observed', observed['bounded_close_control_observed'])


def script_tests(case, inputs):
    source_clean(case, inputs)
    if inputs.tools_archive is None or sha256_file(inputs.tools_archive) != inputs.tools_sha256:
        raise ValueError("script test helper differs from the frozen suite archive")
    allowed = case.recipe["parameters"]["allowed_skips"]
    skip_file, output = case.work / "allowed-skips.json", case.work / "script-tests.json"
    atomic_json(skip_file, allowed)
    code = "import sys;sys.path.insert(0,sys.argv.pop(1));from lurker_lab.suites.python_tests import main;raise SystemExit(main())"
    argv = [inputs.tools["python"], "-c", code, str(inputs.tools_archive), "--source", str(inputs.source),
            "--output", str(output), "--skip-file", str(skip_file)]
    observed = {"executed": 0, "unexpected_skips": [], "complete": False}

    def collect(result):
        try:
            record = read_json(output)
            fields(record, "schema complete discovered executed passed failed skipped unexpected_skips active tests")
            names = [item["id"] for item in record["tests"]]
            outcomes = [item["outcome"] for item in record["tests"]]
            skipped = [item["id"] for item in record["tests"] if item["outcome"] == "SKIP"]
            skipped.extend(subtest["id"] for item in record["tests"] for subtest in item["subtests"] if subtest["outcome"] == "SKIP")
            executed = sum(item['outcome'] != 'SKIP' and 'fixture' not in item for item in record['tests'])
            failed = sum(outcome in {"FAIL", "ERROR", "XFAIL", "XPASS"} for outcome in outcomes)
            complete = (record["schema"] == 1 and type(record["schema"]) is int and record["complete"] is True
                        and all(type(record[name]) is int and record[name] >= 0 for name in ("discovered", "executed", "passed", "failed", "skipped"))
                        and record["active"] is None and record["discovered"] == len(names) and len(names) == len(set(names))
                        and record["executed"] == executed and record["failed"] == failed and failed == 0
                        and record["passed"] == outcomes.count("PASS") and record["skipped"] == len(skipped)
                        and all('fixture' not in item or isinstance(item['fixture'], str)
                                and item['outcome'] in {'ERROR', 'SKIP'} for item in record['tests'])
                        and all(outcome in {"PASS", "FAIL", "ERROR", "SKIP", "XFAIL", "XPASS", "PARTIAL"} for outcome in outcomes))
            observed.update(executed=executed, unexpected_skips=sorted(set(skipped) - set(allowed)), complete=complete)
            case.add_evidence("python-tests", record)
        except (OSError, ValueError, KeyError, TypeError) as error:
            case.add_evidence("python-tests-unavailable", {"path": str(output), "reason": str(error)})

    environment = script_test_environment(case, inputs)
    if case.recipe['host'] == 'freebsd':
        environment = freebsd_script_inputs(case, inputs, environment)
    elif case.recipe['host'] == 'openbsd' and (inputs.source / 'scripts/tests/test_build_openbsd_lkl.py').is_file():
        environment = openbsd_script_inputs(case, inputs, environment)
    case.command("unittest-exit", argv, inputs.source, environment, collect=collect)
    case.check("test-count", observed["executed"])
    case.check("unexpected-skips", observed["unexpected_skips"])
    case.check("individual-records-complete", observed["complete"])
