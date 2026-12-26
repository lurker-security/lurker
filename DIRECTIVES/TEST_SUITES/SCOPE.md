# Test Suites scope

**Start with eleven prepared hosts and the native packages to test.**
The operator can repeat the suite against the same package files any number of times.

## Independent tools

The [deterministic execution rules](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution)
apply from input validation through recovery, reporting and exit. All three
commands must run unattended. Forbid LLM and agent involvement at every step.

See the [package console](ROUND.md#package-console) and [acceptance criteria](ACCEPTANCE.md).

| Tool | Operator supplies | Tool does | Output |
| --- | --- | --- | --- |
| Environment Setup (`./tools/environment/lurker_env.py`) | Site inventory and requested setup inputs | Prepare or verify hosts. Provide an editable clone when requested. | Readiness report |
| Build (`./tools/build/lurker_build.py`) | Prepared hosts, product source and revision | Compile and package once per requested target. Run source checks only on request. | Native packages, manifest and build report |
| Test Suites (`./tools/qa/lurker_test.py`) | Prepared hosts and a published Build ID | Verify, install as necessary, exercise and restore | QA report, case results and raw logs |

Run Setup once and again when prerequisites change. An independently
prepared host can go directly to Build. Build publishes one package per
successful target. QA reads the [release manifest](../BUILD_AND_PACKAGING/packaging/package-interface.md)
and the existing package on each target. Select a specific Build ID for
each run. Repeat QA against that ID while the release is available.

Run each command independently. Never start another tool automatically,
including after an error or retry. Share the site configuration,
package paths and common utilities. The coordinator identifies the suite
from its tools checkout. QA requires no Build report, product source
checkout or Setup receipt. Record the product commit, package SHA-256 and
suite revision separately.

**Developer hosts.** Use the existing development environment. Leave source
checkouts, Git, compilers and package tools in place. If a new package is
necessary, run Build separately. Give QA the new Build ID.
QA uses the same bytes throughout the round. Do not fetch source, check out
a revision, run product source tests, build Lurker or create a replacement
package during QA. A test can compile its own observer. Ship the test
scripts, probes and fixed inputs with the suite. Use a private workspace
for each round.

## Host selection

Use all eleven host entries in `site.toml`. A full run selects all hosts.
Use a [pilot](ROUND.md#development-runs) for one host or all hosts. If one
host is unavailable, continue independent work on the other hosts.

Test the installed CLI. Use [case selection](CASE_SELECTION.md) for the
vault, directory and file methods. Use the [stable filesystem matrix](FILESYSTEMS.md)
for file vaults. Keep experimental filesystems disabled.

## Upstream test machines

Build and QA use the same [eleven targets](../ENVIRONMENT_SETUP/INVENTORY.md#target-profiles).
Use the [OS release and architecture](../ENVIRONMENT_SETUP/INVENTORY.md#setup-recipes)
selected for each package, including [reused builds](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs).
Record the actual OS release or rolling snapshot, architecture and kernel.

## Check readiness without changing the host configuration

The administrator supplies the coordinator, SSH access to the eleven assigned
hosts and accounts with passwordless sudo. Use the assigned physical Mac for
macOS product tests. Never substitute a VM or another host.

Use a short, read-only readiness check inside QA. Do not run a general
development environment audit. Check each requirement where it applies.

| Scope | Check | If unavailable |
| --- | --- | --- |
| Host | SSH identity, noninteractive sudo, worker runtime, clock, lock and working space | Record the reason for every affected case on that host. Continue other hosts. |
| Package | File identity, native compatibility, runtime dependencies, installation rights and safe restoration | Block affected work before changing the installation. |
| Selected case | Required device, filesystem driver, permission, helper or test probe | Block only dependent cases. Continue independent cases. |

Missing Git or Cargo cannot prevent a vault test.
A C compiler is relevant only if a selected test must compile its observer.
A failed product assertion after verified prerequisites remains a failure.

1. Verify the host identity, OS, architecture, account and permissions.
2. Check only the configuration, tools, libraries, plugins, drivers, kernel
   modules, patches and probe dependencies needed by the selected work.
   Build checks development libraries.
   Verify required versions and capabilities on the host. A package name or
   an old inventory alone cannot establish readiness.
3. Check the required storage, devices, graphical session and approvals.
   Record each unmet requirement and the observed value. For insufficient
   space, include the path and the required and available bytes.
4. Mark affected work `BLOCKED`. Stop that work and continue independent
   cases and hosts where safe. An unrelated package change must not block
   a test. Preserve all host, package and device identity checks.

Do not install or repair prerequisites, change OS settings, grant permissions,
upgrade the OS, create VMs, resize disks or manage hardware. Leave remediation
to the administrator. Do not run Environment Setup as part of a test.

### Host permissions

Use private files and directories on each assigned host. The QA plan gives
the worker no storage device, reboot or hardware stress permission.
Collect existing results only from old rounds with these permissions.

Ordinary refusals and worker recovery checks run in the CLI suite.
Run the [separate campaigns](CAMPAIGNS.md) with `--disposable` on the
specified targets. Keep full storage and injected I/O errors on bounded
private fixtures. The suite excludes disabled cases from the plan and
totals. It rejects explicit requests for these cases before SSH.

### Protect the physical Mac

Run the applicable positive, negative and recovery tests. Use bounded, disposable
files and disk images. Check free space first. Verify the test image, mount
and process before each disruptive action. If ownership is uncertain, stop
the affected work and retain the evidence.

### Load installed kernel modules when required

Keep the readiness check read-only. For case preparation and recovery,
the worker may load a required module if it meets the [kernel policy](../SPECS/DEVELOPMENT.md#kernel-integration-boundary).
Use the native loader for the current boot. Do not require the operator
to preload modules. Examples include ZFS on NetBSD and the device mapper
on DragonFly BSD.

Never install, build, patch or replace a missing module in QA. Do not change
boot files or other persistent system settings. If the required module is
absent or the host cannot load it, report the reason and mark the dependent
work `BLOCKED`. Continue independent cases when safe. Preserve any observed
product failure. Leave prerequisite installation to Setup or the administrator.

## Execute and report

- Use the central [case plan](CASE_SELECTION.md). Share procedures across hosts and OS
  families. Select specific variants by platform, encryption method,
  filesystem and assigned resource.
- Verify the supplied package. Reuse a matching installation or install
  those bytes once for the selected product cases. Use fresh fixtures.
  Restore any package changes after safe cleanup. Use the same bytes for
  lifecycle checks, repeats and recovery. Leave Lurker application code unchanged.
- Run ordinary use, feature and functional regression cases first. Then run
  rejection, process interruption and recovery cases. Run full storage and
  injected I/O errors in [separate campaigns](CAMPAIGNS.md).
- From launch through final exit, scripts alone select cases, execute them,
  evaluate assertions, collect logs and generate the consolidated report.
  Do not use an agent, a manual result or OCR for a test decision.
- Account for every planned host and case. Distinguish product failures,
  automation errors and missing prerequisites. Preserve failures and original
  expectations. Include the logs and observations in the [report package](REPORT.md).
  Identical saved inputs and the same suite version must produce identical
  report bytes.

## Acceptance

Use the assigned hosts and check prerequisites directly. If a driver is
missing, block its dependent cases and collect the other results. QA
installs no prerequisites and needs no Setup receipt.
