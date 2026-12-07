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

## Mac release controls

Use the native Mac adapter in `tools/lurker-lab/src/lurker_lab/suites/macos_release.py` for B04.
Freeze the license, icon source, DMG background, and native launcher source before SSH dispatch.
Use the private Python site from the setup receipt.
Keep Cargo output and backend caches outside the detached product checkout.

Record each native build command, child identity, exit status, and log digest.
Before packaging, record the three Rust products and all selected private backends.
Check source pins, patches, backend manifests, and license files without importing product build modules.
Seal this input manifest before the DMG builder starts.

Attach the candidate read-only at a private mount point.
Bind the image path, device inventory, mount point, and volume UUIDs to this operation.
Check the complete app inventory against the sealed inputs.
Compare native sections across stripping and signing.
Resolve private libraries within the app and reject developer library paths.
Check the app metadata, signatures, signer identity, and distribution resources.
Record Finder metadata bytes; this does not give interactive installer credit.

Copy the audited app, then detach only the identified virtual disk with the ordinary native command.
Verify the copied app signature after detach.
Confirm that the original attachment inventory is restored.
Publish the verified DMG without replacing earlier evidence.
Keep the machine lock if build ownership or attachment cleanup is uncertain.

Run positive integration controls only on the shared Mac.
Run malformed-input and ownership rejection controls on a disposable host.
Use inert compiler and image fixtures for tool controls.
These controls do not qualify Lurker or its encryption backends.
B05 and B06 must verify an administrator-owned app copy before installed product cases receive credit.
Preserve the shared Mac's existing application, global commands, drivers, settings, and boot session.
