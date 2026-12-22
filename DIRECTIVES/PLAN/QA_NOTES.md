# Test Suites work instructions

Read this note, [the plan](QA_PLAN.md) and [the feedback](USER_FEEDBACK.md)
after each context reset. Check the scope before each change.
Use ASD-STE100 Simplified Technical English. Keep the design simple.

## Current request

The user requested a pause after the current commits. Leave the third
CLI round under coordinator control. Wait for the user to resume work.
See [the plan](QA_PLAN.md) for the open release and report checks.

```text
wrap up current code changes, commit to git then pause work
```

```text
/goal

This is substantial revamp of the Test Suites architecture.

Read the DIRECTIVE PLANS md file and STAY FOCUSED and STAY ALIGNED to your mission.

Your mission is Test Suites development.

You are not forbidden to touch other parts of the repo. But try to stay focusing on Test Suites development.

This is substantial Test Suites revamp so focus on making robust solid, lean, straightforward architecture and implementation. Don't go overengineering.

Follow KISS, less is more, more is not more.

Focus on working on the Test Suites end to end first for the re-architecture.

Physical and Desktop apps and experimental filesystem are still modules in test suites we don't run for now. Configure to disable them.

run test Suites and do focusd fix if any issues are found.
```

### Architecture request

```text
Build a Test Executor process per Test Suites execution on host.

The Test Suits execute in parallel on all 11 build hosts. Each build host has a Test Executor that manage the execution of all test cases and preparing and consolidation of report on that host.

Test Executor manage the resources that a test cases are granted to.

Regardless of each Test Case outcome, Test Executor will make sure all resource it was granted will be release at the end of test case.
```

## Test Executor

Develop the suite on the coordinator. Let scripts control each test round.
Do not change a host or steer a test during a run. Keep product failures
in the report. Correct suite defects in the suite.

- Use the existing host worker as the Test Executor. Run all 11 hosts in
  parallel. Run one case at a time in a separate child process on each host.
- The executor owns the host lock, installation and host report for the round.
  Its resource manager grants resources to each case and tracks resources
  that Lurker creates. Keep it inside the executor.
- The case uses the granted resources, runs product actions and returns raw
  observations. The shared platform adapter supplies OS observations and
  performs authorized OS operations. The executor compares the observations
  with the expected results in the case specification.
- The executor must release and verify each case resource after every outcome.
  This includes a failed start, a crash, a timeout and an abort. Record the
  test result and cleanup result separately. Cleanup cannot erase a failure.
- If release fails, keep the evidence and protect the resource. Continue
  independent cases only when the executor can verify isolation. Stop work
  on the affected host if the executor cannot establish a safe state.
- Use the same ownership records and OS functions for cleanup and recovery.
  Remove duplicate procedures after the replacement passes its checks.
  Give this change priority over new recovery code for individual failures.
- Generate each host report from a fixed template. The coordinator verifies
  the packages and keeps each host's evidence in a separate directory.
  It generates one combined report.

Keep the current CLI scope and host exclusions. Defer desktop work.
Keep physical disks and experimental filesystems disabled. Exclude Setup,
Build and packaging tests. Preserve the separate desktop worktree.

## Earlier requests

Keep the original wording below for reference. The current scope takes priority.

### Original request

```text
/goal

This is a big one.

We are to revamp the entire Test Suites for Lurker.

Stay hyper focused on the your object. Write this prompt of mine down so you can come back and check for alignment from time to time so you don't drift into misalignment, especially after everytime context is compacted.

Before you work on anything, write down note and plan files in DIRECTIVES/PLAN.

Once any item is done and validated, cross them off or update their status in their relevant notes or plan files.


Your rules of working:
- Stay focused on the objectives.
- Follow Keep It Simple, Stupid; Less is More, More is not More. Follow very strictly.
- Write all your documents, notes and output prose in ASD-STE100 Simplified Technical English (STE)
- You (Codex) are a Test Suites developer. You are NOT a Tester. This is a very critical mental model.


The objectives of Lurker Test Suites:
- Lurker Test Suites is a standard QA Automation test suites.
  - It is tempting to use LLM-based AI Agent such as yourself (Codex) to directly test and steer the testing process of Lurker. But that is NOT, ABSOLUTELY NOT, what we want for the Test Suites.
  - The Test Suites must be standard predefined, deterministic type of QA Test Suites that any human user can trigger in bash shell and wait for it to run end to end from starting testing all the way to providing Test report and consolidate all findings into one final Test report.
  - Obviously the Test report must be prebuilt templates. Then the consolidation of Test results into Reports per Platform (Host) then Consolidate against into 1 unified final Test Report on the coordinator host must be done by prebuilt scripts and toold. Deterministic programming, not probablistic LLM-based AI Agent work.
- Your (Codex) goal is to build this deterministic Test Suites, then run the Test Suites via shell and leave it run. You (Codex) can review and follow the progress to check for isues with the Test Suites but you (codex) MUST REFRAIN from jumping and manually altering the hosts or the test execution yourself. You must update the Test Suites code, then run it.
- Again, You (Codex) are a Test Suites developer. You are NOT a Tester. This is a very critical mental model.
- Your focus is to work on the Test Suites. Your focus is NOT working on the Lurker Codebase, Lurker Environment Setup, Lurker Build, Lurker Ansible or the Build Hosts themselves. You are NOT forbidden from working them - to be clear - you can work on them - but stay HYPER FOCUSED on the Test Suites.
- Your goal is to build the Test Suites: remove all stale, legacy, obsolete test cases; update test cases and test suites structure; update test report templates and consolidation/generation tools for test report, test log, screenshot, evidence.
- If the Test suites record a failed because it's a genuine Bug in Lurker app - it's not your scope to fix it. Your scope is the Test Suites.
- You can work on the codebase, the build host, environment setup, lurker build, lurker ansible if it's can unblock a critical step for Test Suites development to progress. For example, DragonflyBSD host right now can't test Desktop App Lurker yet, then you can update Lurker Env Setup or Lurker Ansible and apply to DragonFlyBSD host so you can move forward with writing Test cases for Desktop App Testing on DragonflyBSD.


The scope of Lurker Test Suites:
- Testing the Lurker binary installed on the 11 build hosts.
- NOT, ABSOLUTELY NOT, testing the Environment Setup or Build and Packaging of Lurker.
- Test both the Lurker CLI and Lurker Desktop.

- Separate the test cases for Physical Disk testing into a separate module and leave it DISABLED. We are NOT to test Physical Disk Encryption at this time yet.
- Separate the test cases for Experimental Filesystem Support testing into a separate modules and leave it DISABLED. We are NOT to test these Experimental Filesystem Support at this time yet

- Lurker Test Suites must test all Encryption Methods of Vault / Directory / File encryption types across all 11 platforms (MacOS, 6 Linux distro, 4 BSD).
- Lurker must test all Filesystem supported by Lurker (exclude the experimental ones) in all Vault Encryption methods on relevant build platforms.

- Manage the test cases in these Categories:
  - By Lurker CLI
    - Vault encryption per all build platforms - Take 1 or 2 best support filesystem to serve as reference, baseline for Vault testing.
    - Remaining Filesystem supported against each Vault encryption
    - Directory encryption per all build platforms
    - File encryption per all build platform
    - Specific, niche test cases for each build platform - For e.g., testing a custom patch or extension Lurker made or testing a specific configuration needed on a build platform
    - Other groups that I may have not thought off
    - Other specific CLI parameters, action, argument testing that are not already covered by other test cases above - the purpose here is UI/UX testing and argument parsing testing for Lurker CLI, to make sure that the list of actions, parameters, argument reaceivable and parseable by Lurker CLI match the Scope (i.e. no regression such as parameter listed as supported but crash when passed to the actual build)
  - By Lurker Desktop App
    - UI/UX and rendering testing
    - Feature testing, similar to CLI test cases above but test cases for Desktop App will NOT focus on testing Encryption method and Filesystem. Instead it will focus on testing if alll features, buttons, functionalities, option, forms in Lurker app work as expected. Substantial overlapse with CLI test cases for Encryption methods and Filesystem is fine.

- The Test Reports with screenshot, and test log must be available on each build host. The Test Report will be generated based on prebuilt template and take in the screenshot and test log as evidence. Structure screenshot and test log that will be used for the Test Report away from other Test log, tmp file, cache files - Testing is usually messy with a lot of output type. I need you to Structure it in a way so that the Test Reports and its evidence and data are in 1 structure independent from other Test output, readily for packaging the Report.
- By "generating" or "generated" Test Reports, I mean the generation done by programming tools and scripts in template and deterministic manner - NOT Generation by AI.
- Then consolidate the packaged Test Reports on all build hosts into the Coordinator host and consolidate into 1 unified final reports.
  - Structure this unified Test Reports in a way so what each build host's packaged Test Report and evidence stay in their own sub directory structure, then the unified Test Report encompass them all.
```

### Coordinator work

Use the coordinator for development and checks. Start `lurker-test` there.
The command operates all build hosts. Avoid repeated host checks by agents.
Use direct host access only when necessary. Keep routine work local.

#### User update

```text
try to do most of your work on this coordinator host.

you can run lurker test from this host and it will handle the test run on all build host.

refrain from keeping checking the host via subagents too much because it could blow up token usage and waste our limited token pool.

use subagent and interact directly with host is fine for high impact critical works. don't abuse it for chores.

for chores, you can also ssh to the build host yourself
```

The lead can use SSH directly from the coordinator for a necessary host check.
Keep product runs under script control.

### Pause request

```text
wrap up and pause work once the current test round finishes and current code change to test suites finish.
```

### Stop request

```text
abort the test
```

### CLI scope and host exclusions

```text
/goal Read the 3 Markdown files right under DIRECTIVES/PLAN

Get back to work on Test Suites development.

I have already given you substantials rules of working. Follow them. DO NOT MISALIGN with my rules and request.

I'm BEING EXPLICIT AND SPECIFIC. Stay FOCUSED and ALIGNED

Implement the configuration for exclusion per hosts we just discussed.

Leave Desktop app test cases, Physical Disk test cases OUT of the scope for your Test Suites development and running Test Suites.

Implement the notes in USER FEEDBACK as well.

clean up all previous build/test log on all 10 builds hosts. Keep only the latest build you intend to use for testing.

Disk space is limited so don't litter my build hosts with anything not neccessary.

Be aware, another Codex thread is working on a separate worktree/branch ../lurker-desktop, don't clear its works
```

The user later paused development and requested a clean start.
Use Git history for the previous results. The old test data was removed.
