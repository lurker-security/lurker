# Existing test scripts

Use this map when you select assertions for a recipe. All names in the table are in `scripts/`.
Add the prefix `test-` to each name. Add `.py` unless the name ends in `.sh`.
The destination identifies the required evidence class. Review each assertion before reuse.

| Existing script names | Destination |
| --- | --- |
| backends, filesystem-cli, mounted-payload, mounted-namespace | V01–V10. Import the measured phase, mount identity and hashes for the planned tuple. |
| credentials, bsd-keyfiles, veracrypt-keyfiles | S08, L01, R07 and R08. Preserve the terminal and binary credential checks. |
| file-encryption-cli | E01–E10. Select each backend independently. Extend the vectors for E07, E09 and E10. |
| desktop-window, desktop-wayland, linux-desktop, linux-frontends | S04–S07, L07 and R06. Label callback evidence separately from actual desktop input. |
| folder-backends, cryptomator, freebsd-directory-filesystems | V02 and R02. Select only the declared engines and backing types. |
| folder-crash, cryptomator-child-crash, cryptomator-fence | R03 and platform close checks. Observe the actual worker and protected mountpoint. |
| linux-bundled, linux-creator, linux-package, macos-package | B04–B06. Match packaged engines and installed bytes. Use the installed path for runtime checks. |
| linux-block-package, linux-core.sh, linux-cross-mode, linux-force-package, linux-loop-lease | Linux V01, V09 and L01–L03. Prove loop ownership before any device change. |
| linux-userspace.sh, linux-userspace-extra | Login-user VeraCrypt and filesystem compatibility. Development overrides give component evidence only. |
| linux-filesystem-round, linux-filesystem-imports, gentoo-native-fresh | Linux V01, V02 and D01–D06. Use the selected distribution and current driver cohort. |
| macos-filesystems, macos-gocryptfs-fuse-t, build-macos-lkl-filesystem-driver | M01–M06. Keep driver build, native controls and installed workflows distinct. |
| bsd-veracrypt, freebsd-filesystem-imports, openbsd-filesystem-imports, openbsd-raid1c | BSD V01 and V03, O01–O05. Use ordinary mount for current reader cases. |
| dragonfly-directory-prerequisites, dragonfly-cryfs-retained-fixes, dragonfly-filesystem-imports | Y01–Y08. Use admitted native routes and the active patches. Research imports give no writable credit. |
| build-netbsd-lkl | Component control only. No NetBSD Btrfs/XFS product admission follows from a driver build. |
| folder-fault, vm-powerloss | Separate bounded fault and guest-copy power-loss campaigns. Never run them implicitly on an assigned build host. |

Use `tests/macos_cli.py` for native terminal controls. Use Rust workspace tests for parser, profile, recovery and Slint checks.
Bind each applicable ignored native Rust test to a named recipe, its environment and its privilege.
Record an excluded test name and scope when the recipe cannot use it.
Use `scripts/tests/` for Python unit tests. Use the native adapter tests in the selected backend build.
Historical `scripts/remote-test/`, `scripts/host-finish*/` and dated plan recipes can supply observations and input definitions.
Replace machine-specific orchestration with the round contract. Keep historical receipts under their original revision.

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
