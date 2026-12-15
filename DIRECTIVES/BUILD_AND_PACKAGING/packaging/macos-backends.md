# macOS app and DMG
Build on the arm64 Mac as the login user with Xcode Command Line Tools, Rust, Python, GNU make, pkg-config, Go, CMake and a build JDK/Maven. Install the Python dependencies in `scripts/requirements-macos-dmg.txt` into the build environment.
Install and approve native macFUSE for VeraCrypt and the local FUSE-T FSKit extension for directory engines. Enable File System Extensions in System Settings. FSKit needs macOS 26 or later. The gocryptfs helper requires FUSE-T 1.2.9.

Build VeraCrypt with `python scripts/build-macos-backends.py --fuse-runtime macfuse`. Stage gocryptfs and CryFS with `scripts/build-folder-backends.py` and the private Java runtime with `scripts/build-cryptomator.py`. From the same checkout build the full artifact with `python scripts/build-macos-dmg.py --folder-backends gocryptfs cryfs cryptomator`. Use the native tools and deployment target recorded in the builder manifests.

Before signing, set the app directories to `0755` and the non-executable files to `0644`.
Keep the executable modes and the runtime links. Apply these changes only to the staged copy.
Record the expected modes in the build input manifest. Verify them on the mounted image and the detached copy.
The login user must be able to read the resources after an administrator copies the app.

Install the app by copying it off the mounted DMG before detaching the image. Keep the CLI, desktop, helper, private executables, notices and sealed runtime together. Physical-device operations require an administrator-controlled installation. The FUSE libraries remain host dependencies. Use ad-hoc signing for development and Developer ID signing and notarization for public releases.

## Private Python tools

`lurker-env apply` prepares a private Python site for DMG builds.
It installs verified `ds-store` and `mac-alias` wheels with the selected Python.
The setup receipt records the wheel digests and the installed file digests.
`lurker-env verify` checks these files again.

The managed development activation exports this site through `PYTHONPATH`.
It sets `PYTHONDONTWRITEBYTECODE=1` to prevent unverified Python cache files.
The qualification worker adds the verified site only to its build subprocess.
Installed product commands use a separate environment without this override.
Keep this site separate from the system Python and the application payload.

For manual builds, use the uv environment procedure in
[the common prerequisites](../../ENVIRONMENT_SETUP/COMMON.md).
