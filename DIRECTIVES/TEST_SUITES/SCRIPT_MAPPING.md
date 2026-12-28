# Test implementation

The [Test Executor](../../tools/lurker-test-suites/src/lurker_lab/suites/executor.py) runs the selected
cases. The [planner](../../tools/lurker-test-suites/src/lurker_lab/suites/planning/) defines the case keys
and expected results. The executor starts the [native helpers](../../tools/lurker-test-suites/src/lurker_lab/suites/native/)
from the worker archive. Use [the QA launcher](README.md) to run the cases.

Build owns the Linux Cargo launchers and the optional DragonFly CryFS and macOS FUSE-T checks in `tools/lurker-build/src/standalone/`.
Environment owns the macOS and NetBSD driver controls in `tools/lurker-env/tests/`.
Run these separately from installed package QA.

Use Rust workspace tests for parser, profile, recovery and Slint checks.
Bind each applicable ignored native Rust test to a named recipe, its environment and its privilege.
Record an excluded test name and scope when the recipe cannot use it.
Run script unit tests from each tool’s `tests/scripts/` directory. See [B03](../BUILD_AND_PACKAGING/CHECKS.md). Use the native adapter tests in the selected backend build.

## Admission to the new catalog

1. Identify the original test's subject, entry point, artifact and expected result.
2. Bind each retained assertion to a stable case key and step ID.
3. Replace prompts to the operator with a fixed probe, action or comparison.
4. Replace human log summaries with typed observations and the reason codes in REPORT.md.
5. Reject recipes that depend on a shared home, mutable checkout, guessed device, model service or historical result.
6. Verify a passing fixture and a deliberately failed assertion before enabling the recipe.
7. Publish the recipe digest with the suite revision.

A future code change that adds a supported action or fixes a defect needs a corresponding case.
Add the expectation and regression vector before accepting its qualification round.

See the [guardian component checks](GUARDIAN.md) for the portable wire-format and supervised worker tests.
