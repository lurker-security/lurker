# Development and test environment

Use the [three independent tools](../TEST_SUITES/SCOPE.md#independent-tools).
All three must follow the [deterministic execution rules](COMMON.md#deterministic-execution).
Each command must finish unattended and publish its own report without an LLM or agent.

Start with a [current stable system](../SPECS/DEVELOPMENT.md#release-targets).
The administrator maintains the OS, kernel and package sources.
[Ansible](../../tools/lurker-env/src/ansible/README.md) installs and upgrades development
packages, creates directories and sets permissions. Run it directly or through
`./tools/lurker-env/lurker_env.py apply`. Setup handles host-specific configuration, development
checkouts and readiness checks. The development packages include reference
tools that end users do not need. See [what ships with Lurker](../SPECS/CATALOGS/PLATFORMS.md#stable-installation).

1. Prepare the [coordinator and common toolchains](COMMON.md).
2. Select the [host profile](HOSTS.md) for prerequisites, drivers and customizations.
3. Configure the [inventory and disposable resources](INVENTORY.md).
4. Run Setup only when you want to prepare or verify a host. A readiness report ends that operation.

Use the [command center](COMMAND_CENTER.md) to manage SSH hosts and monitor
individual Doctor, Ansible and setup jobs in the CLI, TUI or web app.
See [Setup acceptance](TOOL.md#setup-acceptance) for the checks on each host profile.
Use the [setup tool procedure](TOOL.md) to prepare the private site file, run setup, and recover an interrupted operation.
See [console output and logs](OUTPUT.md) for progress, final results and host logs.

Install the [single-file encryption tools](FILE_TOOLS.md) for the file operations under test. Vault readiness is independent of post-quantum recipient support.
See the [Linux distribution profiles](LINUX.md).

## Related commands

[Build and packaging](../BUILD_AND_PACKAGING/README.md) produces native packages.
[Test Suites](../TEST_SUITES/README.md) verifies and tests supplied packages.
Both commands check the prepared hosts directly and run without a Setup receipt.
