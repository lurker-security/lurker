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
| Environment Setup (`lurker-env`) | Site inventory and requested setup inputs | Prepare or verify hosts. Provide an editable clone when requested. | Readiness report |
| Build (`lurker-build`) | Prepared hosts, product source and revision | Compile and package once per requested target. Run source checks only on request. | Native packages, manifest and build report |
| Test Suites (`lurker-test`) | Prepared hosts and a published Build ID | Verify, install as necessary, exercise and restore | QA report, case results and raw logs |

Run Setup once and again when prerequisites change. An independently
prepared host can go directly to Build. Build publishes one package per
successful target. QA reads the [release manifest](../BUILD_AND_PACKAGING/packaging/package-interface.md)
and the existing package on each target. Select a specific Build ID for
each run. Repeat QA against that ID while the release is available.

Run each command independently. Never start another tool automatically,
including after an error, retry or reboot. Share the site configuration,
package paths and common utilities. QA requires no Build report, source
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

## Host selection for this phase

Require all eleven host entries in `site.toml`, including for a development
pilot. Full qualification covers all eleven hosts. A pilot can run cases on
one host from that inventory. If a host is unreachable, continue independent
work on the other selected hosts.

Defer support for smaller inventories and new filters by host, encryption
method, filesystem or OS to a later phase.

## Upstream test machines

Use the [stable OS and package policy](../SPECS/DEVELOPMENT.md) for release
qualification. Select each release's stable targets before Build and use
the same targets for QA. The table records reference systems for this
phase. Review it at each [release update](../SPECS/DEVELOPMENT.md#release-updates).
Record the exact macOS release and rolling package snapshot as applicable.
A result applies only to the system and package recorded for that run.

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
| `dragonflybsd` | DragonFly BSD 6.4.2 | x86_64 |
| `macos` | Physical Mac with Apple silicon | arm64 |

Record the observed OS, architecture, kernel release and Linux distribution
version when available. Check the selected release target and its required
capabilities. An older reference table or installer profile alone cannot
exclude a newly selected stable version. Investigate any mismatch with
the actual build target before crediting the result. For a [saved package](PACKAGE_INSTALLATION.md#candidate-reuse-across-runs),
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

Set these Boolean values in each host table in `site.toml`. Each defaults
to `false`. Set each permission independently.

```toml
[hosts.debian]
ssh = "qa-debian"
allow_reboot = false
allow_hardware_stress_tests = false
allow_physical_device_tests = false
```

- `allow_reboot` permits a normal restart of an assigned Linux or BSD guest.
- `allow_hardware_stress_tests` permits hardware stress, including the
  separate external power-loss campaign. Mark new stress recipes with
  `parameters.hardware_stress = true`. Never target the hypervisor, its
  storage or the real system disk. Use an isolated disposable target for C06.
- `allow_physical_device_tests` permits use of an explicitly assigned
  `physical-sample` device. Never search for a replacement device.
  A guest disk and a private disk image are separate fixture types.

Exclude BSD cases that need an assigned disk if the host has no permitted
disk assignment. Keep tests on private images. If the operator assigns a disk
but the worker cannot verify it, record BLOCKED and leave the disk intact.

Keep ordinary refusals and worker recovery tests. Full storage and I/O errors
on bounded private fixtures do not require hardware stress permission.
Run [fault campaigns](CAMPAIGNS.md) separately with `--disposable`.

Exclude disabled cases from the host plan and totals. Record the restrictions
in the report. Reject an explicit request for an excluded case before SSH.
Save permissions with the round. Withdrawing permission prevents a pending
launch or reboot. It does not stop a worker already in progress.
Keep completed evidence available for collection. If a disk assignment is
withdrawn or a round uses the old permission fields, collect existing
results only. Start a new round to use the current permissions.

### Protect the physical Mac

Keep all three permissions false on the upstream physical Mac. Run
applicable positive, negative and recovery tests. Use bounded, disposable
files and disk images. Check free space first. Verify the test image, mount
and process before each disruptive action. If ownership is uncertain, stop
the affected work and retain the evidence.

### Load installed kernel modules when required

Keep the readiness check read-only. During case preparation or recovery after
an authorized reboot, the worker may load an installed kernel module that
the case needs if it meets the [kernel policy](../SPECS/DEVELOPMENT.md#kernel-integration-boundary).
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
  rejection, crash and recovery cases. Keep full storage, injected I/O errors
  and abrupt power loss in [separate campaigns](CAMPAIGNS.md). Use only
  explicitly assigned resources. Apply the [host permission](#host-permissions).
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
