# Lurker Test Suites architecture goals

## 1. Objective

An operator starts a complete test round with one Bash command on the
coordinator. Use the ID of a published Lurker build.

```bash
./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID --suite cli
```

The coordinator fixes the cases, inputs, expected results, comparison
rules and report templates before dispatch. Scripts control the round
through the final report. No operator or AI agent selects the next
action, evaluates a result or writes a report during the round.

## 2. Architecture priorities

| Priority | Component | Responsibility |
| --- | --- | --- |
| 1 | Host Test Executor | Grant resources, control execution, evaluate observations, verify release and prepare the host report. |
| 2 | Shared platform adapters | Read native OS state and perform operations that the executor authorizes. Return observations and errors. |
| 3 | Test cases | Use the granted resources, run product actions and return raw observations for each step. |

Keep native commands, paths and output formats in the adapters. Use one
Linux adapter for all six distributions. Use one adapter for macOS and
one for each BSD. Distinguish an absent resource from a failed query.

## 3. Execution

Run all 11 hosts in parallel. Run one Test Executor per host for each
round. On each host, run one case at a time in the planned order.

```text
Coordinator
├── Host 01 — Test Executor
├── Host 02 — Test Executor
├── ...
└── Host 11 — Test Executor
              ├── Resource manager
              ├── Platform adapter
              ├── Child process for the active case
              ├── Result evaluation
              └── Host report
```

Run each active case in a separate child process. When a native handle
must stay in the executor, the child runs the product commands.
The executor compares each observation with the case specification.
It records the first failure and the cleanup result separately.

## 4. Resource management

The executor owns the host lock, installation and report for the round.
Keep the resource manager inside the executor.

1. Record the initial host state and each resource grant before use.
2. Track the files, processes, sessions, mounts and devices that Lurker creates.
3. Release case resources after success, failure, failed startup, crash,
   timeout or abort.
4. Verify ownership before each release. Verify the result with the OS.
5. Use the same records and release procedure for cleanup and recovery.
   A repeated recovery request must verify a completed release without
   repeating the operation.

**A failed case must not cause unrelated cases to fail.**

| Observed state | Executor action |
| --- | --- |
| Release verified | Continue with the next eligible case. |
| Resource remains and isolation is verified | Protect the resource. Block only conflicting or dependent cases. Continue independent cases. |
| Ownership or isolation is uncertain | Stop new cases on this host. Keep the lock and evidence. Let the other hosts continue. |

## 5. Test scope

Test the installed Lurker CLI on macOS, six Linux distributions and
four BSD systems. Use the [support catalog](../SPECS/CATALOGS/README.md)
to define coverage. Test LUKS1 only on DragonFly BSD.

| Scope | Status |
| --- | --- |
| All supported vault encryption methods with one or two reference filesystems | Enabled |
| Each remaining stable filesystem with each supported vault method on that platform | Enabled |
| All supported directory and file encryption methods | Enabled |
| CLI actions, options, arguments and error handling | Enabled |
| Platform-specific behavior and interoperability | Enabled |
| Desktop application and helper tests | Outside the suite |
| Device encryption tests | Outside the suite |
| Reboot, sudden power loss and Firefox tests | Outside the suite |
| SQLite persistence and failure tests | Enabled |
| Experimental filesystems | Disabled |
| Environment Setup, Build and Packaging | Outside this revision |

Control experimental filesystems in
`conf/test-modules.toml` ([example](../../tools/lurker-test-suites/conf/examples/test-modules.toml)).
Maintain `conf/test-exclusions.toml` ([example](../../tools/lurker-test-suites/conf/examples/test-exclusions.toml))
between rounds. Review them after relevant package or host changes.
Apply each exclusion before resource allocation. Mark the case
`NOT APPLICABLE`. Show the reason and exclude the case from the pass rate.

## 6. Reports and evidence

Generate each host report from a fixed template. Keep the report, case
data, logs and observations together on that host. Keep
temporary files, caches and other output outside the report package.

The coordinator verifies each package. It keeps each host's report and
evidence in a separate directory under one combined report. Show failures,
blocks, exclusions and interrupted cases. After an abort, preserve
completed results and publish a partial report.

## 7. Development rules

**Codex develops the Test Suites. The Test Suites perform the tests.**

- Keep the design simple. Remove obsolete cases and duplicate procedures.
- Keep resource management, OS operations and reporting out of test cases.
- Make changes on the coordinator. Correct suite defects in the code,
  then run the suite from Bash.
- Do not change a host or steer an active test to obtain a pass.
- Preserve genuine Lurker failures. Product fixes are outside this work.

## 8. Acceptance criteria

An operator can leave the round unattended and obtain one verified
report for all 11 hosts. The same observations and rules must produce
the same results and totals. Each resource must have a verified release
or a recorded reason for retention. Successful cleanup must preserve
the original test result.

Use the [QA plan](QA_PLAN.md) to track implementation and verification.
See the [work instructions](QA_NOTES.md) and [Test Suites specification](../TEST_SUITES/README.md).
