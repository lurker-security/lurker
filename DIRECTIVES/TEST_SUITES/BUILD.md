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

## Native build recipes

| Targets | Build and package input | Installation check |
| --- | --- | --- |
| Six Linux targets | Run `scripts/build-unix.py` and `scripts/build-linux-package.py`. Supply the verified staging archive and its digest. | Use the distribution package manager. Verify both public programs, the private helper, the menu entry and backend discovery. |
| Four BSD targets | Run `scripts/build-unix.py` and `scripts/build-bsd-package.py`. Use the package tool for this OS. | Verify the native package manifest, dependencies, installed files and permissions. |
| macOS | Run the private backend builders and `scripts/build-macos-dmg.py`. Select the full product profile. | Attach the DMG. Copy the app into the assigned installation location. Detach the DMG. Start each product from the copied bundle. |

Use the build options in `docs/unix-packaging.md`, `docs/bsd-packaging.md` and `docs/macos-backends.md`.
Build as the login user. Require administrator control of all executable paths used with elevation.
Use an isolated test installation. If an existing installation has active sessions, block replacement.
Record signature verification and signer identity when the recipe uses a signed package.
A local test package must carry its actual signing status.

Run each installed binary by its recorded path. Remove development overrides from the test environment.
Verify that private engines and the private Java runtime resolve from the package.
Verify host drivers, FUSE libraries and native formatters against the setup recipe.
If a declared build input is missing, record the failed dependency. Never substitute a CLI-only package.
