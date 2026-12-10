# Coordinator and shared prerequisites

## Coordinator requirements

The coordinator (mother host) is the machine where the operator runs `lurker-env` and `lurker-test`. The site administrator prepares this machine and manages the physical or virtual hardware of the eleven targets. Run both commands as an ordinary user. The commands may use the operator's files and start jobs over SSH. Changes to the coordinator OS, VM configuration, and disk capacity are administrator tasks.

| Use | What the administrator must provide |
| --- | --- |
| Install the commands | Provide a Unix environment with Python 3.11 or later. Use uv to install the verified `lurker-lab` wheel and the versions of Jinja2 and MarkupSafe in its [package manifest](../../tools/lurker-lab/pyproject.toml). Make both commands available on the operator's `PATH`. Use direnv only if the checkout uses it. See the [installation procedure](TOOL.md#prepare-the-coordinator). |
| Send a source revision | Install Git. Give the operator a clean local clone with the product commit to build. The coordinator sends that commit as a Git bundle. The operator can select a local commit before pushing it. |
| Connect to the targets | Install the OpenSSH client. Provide a network route, SSH alias, verified server key, and credentials for each of the eleven hosts. Login must work without a prompt. Each remote login must be a non-root account with passwordless sudo to root. |
| Keep test times correct | Synchronize the clocks of the coordinator and targets. Before a new test run takes the host lock, it checks the target clock over SSH. If the difference is more than 60 seconds, correct the clocks and run the command again. |
| Select hosts and paths | Provide a private site file outside Git. Map each of the eleven host IDs to its SSH alias. Set the remote paths, local `output_root`, and number of concurrent hosts. See the [inventory fields and example](INVENTORY.md#site-file). |
| Save setup records and test results | Give the operator writable temporary space and a private output directory owned by that account (mode `0700`). Use a filesystem that supports Unix permissions, file locks, and atomic rename. Allow space for source bundles, test inputs, logs, and the rounds the site will keep. Use the same output root for setup and tests so the suite can find the setup records. |
| Supply test inputs | For cases that use downloaded files, allow HTTPS access to the specified sources or put verified files in the local `fixture_cache`. To reproduce a published report offline, keep the complete round directory. |

Before the first live run, execute `lurker-env inspect --config /path/to/site.toml` as the operator. Check each host's identity and any reported prerequisites. The command can report missing target packages on a stock installation.

## Build and test host requirements

- **Build account.** Install Git, a native C/C++ compiler and build tools, Python and Rust/Cargo. Use the existing user-managed uv and rustup on supported targets. Select the repository Rust package on DragonFly and OpenBSD. BSD packages may provide Python where uv has no native distribution. Resolve actual shim paths through noninteractive SSH. Use nvm for tools that require Node.
- **Native engines.** The selected Unix stages require GNU make, patch, pkg-config and readelf or llvm-readelf. Install Go for gocryptfs, CMake and uv for CryFS, and a compatible JDK with javac and jlink plus Maven for Cryptomator. Use the dependency pins, input hashes and tool checks in the target builders. Provide GnuPG with the required PQ recipient capability and OpenSSL CMS with the selected ML-KEM provider for the corresponding file cases.
- **Host access.** Build as the login user. Verify batch SSH, nonzero login UID and scoped noninteractive sudo. Install elevated tools into administrator-controlled paths. Provide a distinct login identity for access checks. Make a private graphical session available for native desktop tests.
- **Workspace.** Allocate separate source, work, cache and results roots. Check free space on each volume used for extraction, linking, staging and fixtures. Serialize jobs per host, measure capacity before choosing concurrency and use only identified scratch media. Reconcile mounts, devices, workers and test-installed packages when releasing the host.
- **Readiness.** Resolve the compiler, package manager, selected engine build tools and native filesystem tools as the identity that will use them. Verify kernel/module versions, driver permissions and display access. Record the selected revisions and hashes. Use the [host inventory](INVENTORY.md) for paths and assignments.


For a local development build **on the target**, use `cargo build --locked --release -p lurker-cli`, or build both `lurker-helper` and `lurker-desktop` together. Use the native packaging guide for a full candidate with private engines. For the macOS DMG Python dependencies, use `uv venv build/macos-dmg-tools` and `uv pip install --python build/macos-dmg-tools/bin/python -r scripts/requirements-macos-dmg.txt`.
