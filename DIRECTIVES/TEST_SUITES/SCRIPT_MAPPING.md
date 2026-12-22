# Existing test scripts

Use this map when you select assertions for a recipe. Use `tools/qa/cases/` for the table below.
Add the prefix `test-` to each name. Add `.py` unless the name ends in `.sh`.
The destination identifies the required evidence class. Review each assertion before reuse.

| Existing script names | Destination |
| --- | --- |
| backends, filesystem-cli, mounted-payload, mounted-namespace | V01–V10. Import the measured phase, mount identity and hashes for the planned tuple. |
| credentials, bsd-keyfiles, veracrypt-keyfiles | S08, L01, R07 and R08. Preserve the terminal and binary credential checks. |
| file-encryption-cli | E01–E10. Select each backend independently. Extend the vectors for E07, E09 and E10. |
| desktop-window, desktop-wayland, linux-desktop, linux-frontends | S04–S07, L07 and R06. Label callback evidence separately from actual desktop input. |
| folder-backends, cryptomator | V02 and R02. Select only the declared engines and backing types. |
| folder-crash | R03 SQLite writer. The executor controls the worker and checks the close and readback. |
| cryptomator-child-crash, cryptomator-fence | Platform close checks. Observe the actual worker and protected mountpoint. |
| linux-bundled, linux-creator, linux-package, macos-package | B04–B06. Match packaged engines and installed bytes. Use the installed path for runtime checks. |
| linux-block-package, linux-cross-mode, linux-force-package, linux-loop-lease | Linux V01, V09 and L01–L03. Prove loop ownership before any device change. |
| linux-userspace-extra | Login-user VeraCrypt and filesystem compatibility. Development overrides give component evidence only. |
| linux-filesystem-round, linux-filesystem-imports, gentoo-native-fresh | Linux V01, V02 and D01–D06. Use the selected distribution and current driver cohort. |
| macos-filesystems | M01–M06. Keep driver build, native controls and installed workflows distinct. |
| bsd-veracrypt, freebsd-filesystem-imports, openbsd-filesystem-imports, openbsd-raid1c | BSD V01 and V03, O01–O05. Use ordinary mount for current reader cases. |
| dragonfly-filesystem-imports | Y01–Y08. Use admitted native routes and the active patches. Research imports give no writable credit. |
| folder-fault | Separate bounded fault campaign. Run only on an assigned disposable target. |

[C06](CAMPAIGNS.md#abrupt-power-loss) uses `powerloss_case.py` and `powerloss_workload.py` in `tools/qa/cases/`. The operator supplies the external power controller.

Build owns the Linux Cargo launchers and the optional DragonFly CryFS and macOS FUSE-T checks in `tools/build/checks/`.
Environment owns the macOS and NetBSD driver controls in `tools/environment/tests/`.
Run these separately from installed package QA.

Use `tools/qa/cases/macos_cli.py` for native terminal controls. Use Rust workspace tests for parser, profile, recovery and Slint checks.
Bind each applicable ignored native Rust test to a named recipe, its environment and its privilege.
Record an excluded test name and scope when the recipe cannot use it.
Run script unit tests from each tool’s `tests/scripts/` directory. See [B03](../BUILD_AND_PACKAGING/CHECKS.md). Use the native adapter tests in the selected backend build.
## Admission to the new catalog

1. Identify the original test's subject, entry point, artifact and expected result.
2. Bind each retained assertion to a stable case key and step ID.
3. Replace prompts to the operator with a fixed probe, action or comparison.
4. Replace human log summaries with typed observations and the reason codes in REPORT.md.
5. Reject recipes that depend on a shared home, mutable checkout, guessed device, model service or historical result.
6. Verify a passing fixture and a deliberately failed assertion before enabling the recipe.
7. Publish the recipe digest with the suite revision.

A future code change that adds a supported action or fixes a defect needs a corresponding case.
Add the expectation and regression vector before accepting its qualification round.


See the [guardian component checks](GUARDIAN.md) for the portable wire-format and supervised worker tests.
