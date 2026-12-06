# Native build and installation cases

Run these cases on each of the eleven hosts. Use the frozen checkout and the selected host recipe.
Give each case its own receipt. Use the installed release for all subsequent product cases.

| ID | Procedure | Required evidence |
| --- | --- | --- |
| B01 | Run `cargo check --locked --workspace`. | All four workspace members compile on this host. Record the compiler, target triple and lockfile digest. |
| B02 | Run `cargo test --locked --workspace`. | Record each test binary and its passed, failed and ignored counts. An ignored test has no native execution credit. |
| B03 | Run `python -m unittest discover -s scripts/tests` with the recipe Python. | Record each test name and outcome. Compare skips with the frozen OS-specific skip list. Fail an unexpected skip or an empty selection. |
| B04 | Build the full release with all applicable private backends. | Record the CLI, helper, desktop, private engines, native dependencies, notices and source digests. Match each file against the build manifest. |
| B05 | Make the native distribution artifact from B04. Install it through the target profile. | Record the package identity, digest, installation prefix and file owners. Match the installed executable bytes to the candidate. |
| B06 | Remove the candidate after product tests. Install the same artifact again. | Verify that owned package files disappear on removal. Verify the reinstalled digests. Restore the initial installation state after the check. |

Use the [environment and package specifications](../ENVIRONMENT_SETUP/README.md) to produce the native artifact. Verify the two public programs, helper, desktop integration, private engines, private Java runtime where applicable, manifests, dependencies and permissions. On macOS run the copied app after detaching the DMG. Record signing status and signer identity. Use administrator-controlled paths for elevated operations and clear build-time overrides.


## Unix staging controls

Run `python -m unittest discover -s scripts/tests -p test_stage_unix.py` on the target. Cover external symlinks, traversal, special files, internal runtime links, source/binary identity, missing runtimes, dependency failure and competing publication. Verify FreeBSD ships the dormant shutdown materials at their expected package paths.
