# Lurker Agent Guide

Read these before editing:

1. `DIRECTIVES/SPECS/ARCHITECTURE.md`
2. `DIRECTIVES/SPECS/DEVELOPMENT.md` for development policy
3. `DIRECTIVES/SPECS/CATALOGS/README.md` and the relevant profiles for platform, encryption or filesystem changes
4. `README.md` only for current user-facing build/install wording

The Rust workspace is in `lurker/`. Run Cargo there or pass `--manifest-path lurker/Cargo.toml` from the repository root. Run repository scripts from the repository root.

Non-negotiables:

- Linux, macOS and the four BSDs follow the support catalog in `DIRECTIVES/SPECS/CATALOGS/README.md`. Physical-device encryption setup is in scope on all six OSes where feasible. Check the device adapter scope and native qualification for each OS.
- First-class products are `lurker` CLI and `lurker-desktop`, both on top of `lurker-core`.
- `lurker-helper` is internal. The desktop app uses it; the desktop app must not shell out to the CLI.
- Use native system facilities for kernel crypto/filesystem operations (`cryptsetup`, formatters, mount tools, BSD base commands, macOS `hdiutil`/`diskutil`). Package third-party encryption engines privately; follow `DIRECTIVES/SPECS/CATALOGS/PLATFORMS.md`. Never elevate a user-writable private executable. macOS FUSE remains a separately installed prerequisite.
- Single-file CLI encryption embeds age and uses installed GnuPG and OpenSSL as unprivileged optional dependencies. Follow `DIRECTIVES/SPECS/CATALOGS/FILES.md` for these backends.
- Do not reintroduce Tauri, Electron, or any WebView stack.
- The desktop app is Slint + winit + software renderer.
- `lurker/crates/lurker-desktop/build.rs` intentionally uses Slint `material`; do not switch styles casually.
- Create profiles are hardcoded and opinionated. Do not move them into an external config file.
- If create cipher behavior changes, update `lurker/crates/lurker-core/src/workflow.rs`, `DIRECTIVES/SPECS/CATALOGS/VAULTS.md`, and any user-facing docs together.

## Directive lifecycle

Use `DIRECTIVES/` only for Markdown specifications, instructions, active
plans and roadmap prose. Markdown may include illustrative code snippets.
Operational code must never load or parse files from `DIRECTIVES/`.

Keep configuration examples, executable recipes, templates, fixtures and
machine-readable data with the tools that use them. Keep Env and Ansible in
[tools/lurker-env/](tools/lurker-env/), Build in
[tools/lurker-build/](tools/lurker-build/) and Test Suites in
[tools/lurker-test-suites/](tools/lurker-test-suites/) in this Git repository.
Each tool owns its `src/`, `conf/` and private support modules. Keep operator
settings in each tool's Git-ignored `conf/site.toml`. Track only public
examples and defaults.
Put generated documentation in `docs/`. Keep inactive research samples
and their manifests in `docs/research/` and link to them from the roadmap.

Keep current product behavior and development policy in `DIRECTIVES/SPECS/`.
Write product specifications in the present tense. Describe inputs, behavior,
limits and observable results. Keep only TODO or IN PROGRESS work in
`DIRECTIVES/PLAN/`. Before retiring a plan, verify each item against the
implementation, rewrite the completed behavior in its owning specification
and update references. Keep unfinished work explicit. Remove the plan when
no open items remain. Git retains its history.

Use the following specification directories for the three commands.

- [Environment Setup](DIRECTIVES/ENVIRONMENT_SETUP/README.md) covers host preparation, configuration, shared prerequisites and inventory.
- [Build and Packaging](DIRECTIVES/BUILD_AND_PACKAGING/README.md) covers source validation, compilation, package creation, native audits and the package interface.
- [Test Suites](DIRECTIVES/TEST_SUITES/README.md) covers package installation and restoration, test cases, platform matrices, acceptance rules and report behavior.

Index modules from the respective README. Link to these specifications from other documentation. Keep historical run reports, failure logs and retired plans out of the tracked specifications. Use a plain filesystem for directory encryption cases and exercise disk encryption separately.

## Parallel host development

1. Assign one development subagent to each build host. Use eleven assignments in parallel where resources permit. Keep a single owner for each host, including its assigned disposable fixtures. Give shared code, integration, the all-host run and final acceptance to the lead.
2. Before dispatch, give each agent a private brief. Include its host and permitted resources, code ownership, revision pins, previous evidence, exact tasks, commands, acceptance checks and stopping conditions. Keep briefs, site files, keys, logs and host reports outside Git.
3. Give each agent one assignment through completion. Have it record progress in its private notes and send one final summary. Escalate early only for a decision, a shared conflict or an unsafe condition that prevents further work. Continue independent work. Check at handoff or after an agreed deadline. Avoid routine polling.
4. Give each host to one operator at a time. End individual host work before the all-host run. The operator starts the console command. Scripts alone select cases, execute steps, evaluate assertions, collect evidence and render reports. No agent, model or OCR service participates in those operations.

## README encryption table layout

- Keep one encryption support matrix with all OS columns. Do not split it into multiple tables.
- Expand the encryption table to fill all available README width. Let the Encryption column absorb spare width while keeping OS columns compact.
- Keep the encryption table within GitHub's rendered README width without horizontal scrolling. Size OS columns to their contents; avoid oversized fixed-width columns or footer cells that force overflow.
- Keep every OS name on one unbroken line. Do not insert zero-width spaces, soft breaks, or line breaks inside OS headers.
- Use one Apple Encryption row for macOS disk images and encrypted APFS devices. Keep APFS in the filesystem table.
- Render the softraid label on exactly two lines: `softraid`, then `CRYPTO`.
- See [frontend checks](DIRECTIVES/TEST_SUITES/FRONTENDS.md) for rendered layout verification.
