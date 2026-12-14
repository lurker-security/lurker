# Test Suites scope

**Start with eleven prepared hosts and the native packages to test.**
The operator can repeat the suite against the same package files any number of times.

## Independent tools

This decision controls implementation. It supersedes the combined build and
test procedure, including P06 and older examples in the platform guides.
The [deterministic execution rules](../ENVIRONMENT_SETUP/COMMON.md#deterministic-execution)
apply from input validation through recovery, reporting and exit. All three
commands must run unattended. Forbid LLM and agent involvement at every step.

Use the [package console](ROUND.md#package-console) for QA. Track native
acceptance separately in the [completion checklist](COMPLETION_CHECKLIST.md).

| Tool | Operator supplies | Tool does | Output |
| --- | --- | --- | --- |
| Environment Setup (`lurker-env`) | Site inventory and requested setup inputs | Prepare or verify hosts. Provide an editable clone when requested. | Readiness report |
| Build (`lurker-build`) | Prepared hosts, product source and revision | Compile and package once per requested target. Run source checks only on request. | Portable native packages, manifest and build report |
| Test Suites (`lurker-test`) | Prepared hosts and existing native packages | Verify, install as necessary, exercise and restore | QA report, case results and raw logs |

Each tool must run without a previous run of either other tool. Never start
another tool automatically, including after an error, retry or reboot.
The tools can share an inventory, SSH transport, host identity checks, locks,
file transfer and read-only probes. They must work with separate output roots.
No tool may require another tool's report, setup receipt or run archive.

The operator can use an existing OS and install prerequisites independently.
Build can use any suitable source checkout. Tests must accept [native packages](BUILD.md#candidate-reuse-across-runs)
from Build or another producer. Record the package SHA-256 and suite revision
separately. Record an unknown product revision when the producer did not supply one.

**P06 superseded.** Remove the product checkout requirement for every QA round.
The installed test tool must run without Git, product source, a source bundle,
`Cargo.lock` or a build directory on the coordinator or workers. Ship test scripts,
probes and fixed test data with the suite. Keep a private workspace per round.
A case can compile its own observer if necessary. Never compile Lurker, a
product component or a source test in a QA round.

## Host selection for this phase

Require all eleven host entries in `site.toml`, including for a development
pilot. Full qualification covers all eleven hosts. A pilot can run cases on
one host from that inventory. If a host is unreachable, continue independent
work on the other selected hosts.

Defer support for smaller inventories and new filters by host, encryption
method, filesystem or OS to a later phase.

## Upstream test machines

These are the upstream reference systems for this phase. The release numbers
describe the test environment. They do not set minimum or maximum versions.
A test result applies only to the machine and release recorded for that run.

| Host ID | Upstream reference system | Architecture |
| --- | --- | --- |
| `archlinux` | Arch Linux, rolling release | x86_64 |
| `debian` | Debian 13 | x86_64 |
| `ubuntu` | Ubuntu 26.10 | x86_64 |
| `fedora` | Fedora 45 | x86_64 |
| `opensuse` | openSUSE Leap 16.1 | x86_64 |
| `gentoo` | Gentoo, VERSION_ID 2.18 | x86_64 |
| `freebsd` | FreeBSD 15.1 | amd64 |
| `netbsd` | NetBSD 11.1 | amd64 |
| `openbsd` | OpenBSD 8.0 | amd64 |
| `dragonflybsd` | DragonFly BSD 6.5-DEVELOPMENT | x86_64 |
| `macos` | Physical Mac with Apple silicon | arm64 |

Record the observed OS, architecture, kernel release and Linux distribution
version when available. Do not reject a host because its release differs
from this table or the installer profile. Verify the assigned platform and
the capabilities each case needs. For a [saved package](BUILD.md#candidate-reuse-across-runs),
check compatibility on the current host. Within a reboot case, still check
that the expected machine and kernel returned.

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
| Selected case | Required device, filesystem driver, permission, helper, display or test probe | Block only dependent cases. Continue independent cases. |

For example, missing Git or Cargo cannot prevent a vault test. Missing X11
access can block an X11 desktop test while an independent CLI test runs.
A C compiler is relevant only if a selected test must compile its observer.
A failed product assertion after verified prerequisites remains a failure.

1. Verify the host identity, OS, architecture, account and permissions.
2. Check only the configuration, tools, libraries, plugins, drivers, kernel
   modules, patches and probe dependencies needed by the selected work.
   Build owns the development library checks in P10.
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

### Disruptive tests

Set `allow_disruptive_tests` in each host table in `site.toml`. The same
rule applies to all eleven hosts. Omission means `false`.

```toml
[hosts.debian]
ssh = "qa-debian"
allow_disruptive_tests = true
allow_reboot = true

[hosts.macos]
ssh = "qa-mac"
allow_disruptive_tests = false
```

- **False** excludes disruptive cases from the host plan and totals. Record
  the restriction in the report. Reject an explicit request for an excluded
  case or campaign before SSH. Keep ordinary refusal and worker recovery tests.
- **True** permits supported disruptive cases on that host. Keep the device
  checks and case prerequisites. For a normal reboot or external power cut,
  also assign a disposable guest with `allow_reboot = true`.

This rule covers reboots, shutdowns, power cuts, full-storage and I/O fault
campaigns, physical media changes and deliberate CPU or memory exhaustion.
Mark new disruptive recipes with `parameters.disruptive = true`.
Run [fault campaigns](CAMPAIGNS.md) separately. Use test storage for faults
and an isolated guest copy for abrupt power loss. Never target the hypervisor
or its physical storage.

Save permissions with the round. Withdrawing permission prevents a pending
disruptive launch or reboot. It does not stop a worker already in progress.
Keep completed evidence available for collection.

### Protect the physical Mac

Keep `allow_disruptive_tests = false` on the upstream physical Mac. Run
applicable positive, negative and recovery tests. Use bounded, disposable
files and disk images. Check free space first. Verify the test image, mount
and process before each disruptive action. If ownership is uncertain, stop
the affected work and retain the evidence.

### P11 — Load installed kernel modules when required

Keep the readiness check read-only. During case preparation or recovery after
an authorized reboot, the worker may load an installed kernel module that
the case needs. Use the native loader for the current boot. Do not require
the operator to preload modules. Examples include HAMMER2 on FreeBSD,
ZFS on NetBSD and the device mapper on DragonFly BSD.

Never install, build, patch or replace a missing module in QA. Do not change
boot files or other persistent system settings. If the required module is
absent or the host cannot load it, report the reason and mark the dependent
work `BLOCKED`. Continue independent cases when safe. Preserve any observed
product failure. Leave prerequisite installation to Setup or the administrator.

## Execute and report

- Use the central [case plan](PLAN.md). Share procedures across hosts and OS
  families. Select specific variants by platform, encryption method,
  filesystem and assigned resource.
- Verify the supplied package. Reuse a matching installation or install
  those bytes once for the selected product cases. Use fresh fixtures.
  Restore any package changes after safe cleanup. Use the same bytes for
  lifecycle checks, repeats and recovery. Leave Lurker application code unchanged.
- Run ordinary use, feature and functional regression cases first. Then run
  rejection, crash and recovery cases. Keep full storage, injected I/O errors
  and abrupt power loss in [separate campaigns](CAMPAIGNS.md). Use only
  explicitly assigned resources. Apply the [host permission](#disruptive-tests).
- From launch through final exit, scripts alone select cases, execute them,
  evaluate assertions, collect logs and generate the consolidated report.
  No AI agent or manual interpretation may supply a result. Keep OCR and
  optional physical USB tests deferred.
- Account for every planned host and case. Distinguish product failures,
  automation errors and missing prerequisites. Preserve failures and original
  expectations. Link the available logs and evidence from the offline report.
  Identical saved inputs and the same suite version must produce identical
  report bytes.

## Acceptance

An independently prepared host with the required capabilities must be able
to run the selected cases without a setup receipt. If one driver is missing,
show the block for the dependent cases and collect the other results. Neither
path may install prerequisites or ask an agent to intervene.
