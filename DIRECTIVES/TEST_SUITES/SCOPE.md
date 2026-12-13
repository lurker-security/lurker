# Test Suites scope

**Start with eleven prepared hosts. Check readiness, then test Lurker.**
Environment Setup is a separate task. A host may use an existing OS installation
and independently installed prerequisites. The planner, coordinator and native
worker do not require an installer record. The [round procedure](ROUND.md)
starts with the operator's site inventory and selected product revision.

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

1. Verify the host identity, OS, architecture, account and permissions.
2. Check the configuration, tools, compilers, SDKs, libraries, plugins, drivers,
   kernel modules and patches required for development, build and testing.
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

## Execute and report

- Use the central [case plan](PLAN.md). Share procedures across hosts and OS
  families. Select specific variants by platform, encryption method,
  filesystem and assigned resource.
- Build one native release per host when needed. Otherwise verify and reuse
  the saved release. The suite may install the Lurker package under test,
  create disposable fixtures, clean up owned resources and restore the
  original package state. Leave Lurker application code unchanged.
- Run ordinary use, feature and functional regression cases first. Then run
  rejection, crash and recovery cases. Keep full storage, injected I/O errors
  and abrupt power loss in [separate campaigns](CAMPAIGNS.md). Use only
  explicitly assigned resources. Never reboot the physical Mac.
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
