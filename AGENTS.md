# Lurker Agent Guide

Read these before editing:

1. `DIRECTIVES/SPECS/ARCHITECTURE.md`
2. `DIRECTIVES/SPECS/DEVELOPMENT.md` for development policy
3. `DIRECTIVES/SPECS/ENCRYPTION.md` if the task touches create defaults, ciphers, crypto flags, or related docs
4. `README.md` only for current user-facing build/install wording

Non-negotiables:

- Linux, macOS and the four BSDs follow the approved matrix in `DIRECTIVES/SPECS/ENCRYPTION.md`. Physical-device encryption setup is in scope on all six OSes where feasible. Check the device adapter scope and native qualification for each OS.
- First-class products are `lurker` CLI and `lurker-desktop`, both on top of `lurker-core`.
- `lurker-helper` is internal. The desktop app uses it; the desktop app must not shell out to the CLI.
- Use native system facilities for kernel crypto/filesystem operations (`cryptsetup`, formatters, mount tools, BSD base commands, macOS `hdiutil`/`diskutil`). Package third-party encryption engines privately; follow `DIRECTIVES/SPECS/CROSS_PLATFORMS.md`. Never elevate a user-writable private executable. macOS FUSE remains a separately installed prerequisite.
- Single-file CLI encryption embeds age and uses installed GnuPG and OpenSSL as unprivileged optional dependencies. Follow `DIRECTIVES/SPECS/FILE_ENCRYPTION.md` for these backends.
- Do not reintroduce Tauri, Electron, or any WebView stack.
- The desktop app is Slint + winit + software renderer.
- `apps/lurker-desktop/build.rs` intentionally uses Slint `material`; do not switch styles casually.
- Create profiles are hardcoded and opinionated. Do not move them into an external config file.
- If create cipher behavior changes, update `crates/lurker-core/src/workflow.rs`, `DIRECTIVES/SPECS/ENCRYPTION.md`, and any user-facing docs together.

## Directive lifecycle

Keep current product behavior and development policy in `DIRECTIVES/SPECS/`.
Write product specifications in the present tense. Describe inputs, behavior,
limits and observable results. Keep only TODO or IN PROGRESS work in
`DIRECTIVES/PLAN/`. Before retiring a plan, verify each item against the
implementation, rewrite the completed behavior in its owning specification
and update references. Keep unfinished work explicit. Remove the plan when
no open items remain. Git retains its history.

Keep current development and test host setup, configuration, prerequisites and packaging specs in `DIRECTIVES/ENVIRONMENT_SETUP/`. Keep current test cases, platform matrices, acceptance rules, test recipes and report templates in `DIRECTIVES/TEST_SUITES/`. Index modules from the respective README. Link to these specifications from other documentation. Keep historical run reports, failure logs and retired plans out of the tracked specifications. Use a plain filesystem for directory encryption cases and exercise disk encryption separately.

For setup and packaging read [the environment specifications](DIRECTIVES/ENVIRONMENT_SETUP/README.md). For verification read [the test suite](DIRECTIVES/TEST_SUITES/README.md).

## README encryption table layout

- Keep one encryption support matrix with all OS columns. Do not split it into multiple tables.
- Expand the encryption table to fill all available README width. Let the Encryption column absorb spare width while keeping OS columns compact.
- Keep the encryption table within GitHub's rendered README width without horizontal scrolling. Size OS columns to their contents; avoid oversized fixed-width columns or footer cells that force overflow.
- Keep every OS name on one unbroken line. Do not insert zero-width spaces, soft breaks, or line breaks inside OS headers.
- Render the merged softraid label on exactly two lines: `softraid`, then `CRYPTO / RAID1C`. Keep the entire second line together.
- See [frontend checks](DIRECTIVES/TEST_SUITES/FRONTENDS.md) for rendered layout verification.
