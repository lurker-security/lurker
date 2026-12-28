# Coordinator and shared prerequisites

## Deterministic execution

This rule applies to Environment Setup, Build and Packaging, and Test Suites.
Each tool must complete its own operation from one console command. The operator
supplies the requested inputs and starts the command. Each tool must work
without running either of the other two, even after an error.

- Use versioned scripts and explicit rules for input validation, host selection,
  prerequisite checks, execution, timeouts, retries, recovery and cleanup.
  Use scripts to parse logs, classify results, collect evidence, generate the
  tool's report and return its documented exit code. Require no prompts or
  manual steps during the operation.
- **LLM involvement is forbidden from start to finish.** No local or remote model
  or AI agent may plan, direct, monitor, interpret, correct or complete a run.
  No model may supply results, edit evidence, choose retries or generate reports.
  This applies equally to workers, child processes, interrupted runs and replay.
- Use fixed selection and comparison rules. Record the resolved inputs,
  versions, digests and relevant host observations. The same inputs and
  observations must give the same decisions, results and exit status.
  Record run IDs, clocks and random values separately from acceptance rules.
  Replay of identical frozen evidence with the same renderer must produce
  identical report bytes. Never change a failed result to obtain a pass.
- If a prerequisite or external approval is missing, record the exact reason,
  affected target and required action. Stop dependent work, finish independent
  work safely and exit with a report. Never wait indefinitely for a person or
  agent. An operator can supply missing access outside the run and explicitly
  resume a supported operation or start a new one.

For acceptance, run each tool on its own with standard input closed, no model
service or credentials, and no records from either other tool. Check success,
an unmet prerequisite, a deliberate failure and an interrupted connection.
Verify bounded completion, cleanup or recorded retention, evidence, report and
exit status without any intervention. Repeat the same recorded inputs to check
the decisions. These checks are required before declaring the separation complete.

## Coordinator requirements

The coordinator (mother host) runs the selected tool as an ordinary user.
The administrator supplies this machine and manages the hardware or virtual
hardware of the eleven targets. Leave OS administration of the coordinator,
VM configuration and storage capacity to the administrator.

| Use | What the administrator must provide |
| --- | --- |
| Run the scripts | Provide Unix, Git, uv and Python 3.11 or later. [Prepare the coordinator](TOOL.md#prepare-the-coordinator) with the checkout and the dependencies for [Env](../../tools/lurker-env/pyproject.toml), [Build](../../tools/lurker-build/pyproject.toml) or [Test Suites](../../tools/lurker-test-suites/pyproject.toml). |
| Install or upgrade host packages | Provide `ansible-playbook` and the `community.general` collection. [Standalone Ansible](../../tools/lurker-env/src/ansible/README.md) uses a separate inventory. Env derives playbook targets from its site file. |
| Send a source revision | Supply the selected product commit for Setup operations that provide a clone and for Build. [QA](../TEST_SUITES/SCOPE.md#independent-tools) uses Git on the coordinator to identify the suite. It requires no product source on the test hosts. |
| Connect to the targets | Install the OpenSSH client. Provide a network route, SSH alias, verified server key, and credentials for each of the eleven hosts. Login must work without a prompt. Each remote login must be a non-root account with passwordless sudo to root. |
| Keep test times correct | Synchronize the clocks of the coordinator and targets. Before a new test run takes the host lock, it checks the target clock over SSH. If the difference is more than 60 seconds, correct the clocks and run the command again. |
| Select hosts and paths | Configure `tools/lurker-env/conf/site.toml` for Env, `tools/lurker-build/conf/site.toml` for Build and [`tools/lurker-test-suites/conf/site.toml`](../TEST_SUITES/COMMAND_CENTER.md#site-and-hosts) for Test Suites. Full qualification uses all eleven native targets. Map each managed host to its SSH alias. Set the remote paths, local `output_root`, and number of concurrent hosts. See the [inventory fields and example](INVENTORY.md#site-file). |
| Save operation results | Give the operator writable temporary space and a private output directory (mode `0700`). Require Unix permissions, locks and atomic rename. Allow space for the selected inputs, logs and retained results. Build and QA use the same configured package root on each machine. |
| Supply QA inputs | Provide the target packages. The suite includes the PDFs and [reader fixtures](../TEST_SUITES/FIXTURES.md#reader-fixtures). Retain the complete QA round for offline replay. |

Use `./tools/lurker-env/lurker_env.py doctor` to check the requirements on each host. Build and QA check their own requirements directly.

## Pinned source downloads

The shared downloader checks the host's cached file against the pinned SHA-256
digest before reuse. On a cache miss, it allows up to eight HTTPS attempts
within 30 minutes per file, including waits and transfer time.
Only HTTP 429 triggers a retry. The delay grows exponentially from 10 seconds
with random jitter and a five-minute cap to spread requests across hosts.

A valid `Retry-After` in seconds or as an HTTP date sets the minimum wait,
even above five minutes. If the wait leaves no time for another attempt,
the downloader returns the rate-limit error. It discards partial, late or
unverified downloads. These rules apply to pinned sources fetched by Setup
and Build. Native package managers retain their own retry policies.

## Build and test host requirements

Apply each requirement only to the operations that use it. Build checks
compilers, SDKs, development libraries and packaging tools. QA checks the
[host and case prerequisites](../TEST_SUITES/SCOPE.md#check-readiness-without-changing-the-host-configuration).
A missing build tool alone cannot block a product test.

- **Build account.** Install Git, a native C/C++ compiler and build tools, Python and Rust/Cargo. Use the existing user-managed uv and rustup on supported targets. Select the repository Rust package on DragonFly and OpenBSD. BSD packages may provide Python where uv has no native distribution. Resolve actual shim paths through noninteractive SSH. Use nvm for tools that require Node.
- **Native engines.** The selected Unix stages require GNU make, patch, pkg-config and, outside macOS, readelf or llvm-readelf. Install Go for gocryptfs, CMake and uv for CryFS, and a compatible JDK with javac and jlink plus Maven for Cryptomator. Use the [target requirements](INVENTORY.md#setup-recipes). Provide GnuPG with the required PQ recipient capability and OpenSSL CMS with the selected ML-KEM provider for the corresponding file cases.
- **Host access.** Build as the login user. Verify batch SSH, nonzero login UID and scoped noninteractive sudo. Install elevated tools into administrator-controlled paths. Provide a distinct login identity for access checks. Use a private graphical session for standalone window checks.
- **Workspace.** Allocate separate source, work, cache and results roots. Check free space on each volume used for extraction, linking, staging and fixtures. Serialize jobs per host, measure capacity before choosing concurrency and use only identified scratch media. Reconcile mounts, devices, workers and test-installed packages when releasing the host.
- **Readiness.** Resolve the compiler, package manager, selected engine build tools and native filesystem tools as the identity that will use them. Check driver permissions and display access. Record the selected revisions and hashes. Use the [host inventory](INVENTORY.md) for paths and assignments.

See the [macOS Python prerequisites](HOSTS.md#python-tools-for-dmg-builds)
and [local development builds](../BUILD_AND_PACKAGING/README.md#local-development-builds).
