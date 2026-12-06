# macOS app and DMG
Build on the arm64 Mac as the login user with Xcode Command Line Tools, Rust, Python, GNU make, pkg-config, Go, CMake and a build JDK/Maven. Install the Python dependencies in `scripts/requirements-macos-dmg.txt` into the build environment.
Install and approve native macFUSE for VeraCrypt and the local FUSE-T FSKit extension for directory engines. Enable File System Extensions in System Settings. FSKit needs macOS 26 or later. The gocryptfs helper requires FUSE-T 1.2.9.

Build VeraCrypt with `python scripts/build-macos-backends.py --fuse-runtime macfuse`. Stage gocryptfs and CryFS with `scripts/build-folder-backends.py` and the private Java runtime with `scripts/build-cryptomator.py`. From the same checkout build the full artifact with `python scripts/build-macos-dmg.py --folder-backends gocryptfs cryfs cryptomator`. Use the native tools and deployment target recorded in the builder manifests.

Install the app by copying it off the mounted DMG before detaching the image. Keep the CLI, desktop, helper, private executables, notices and sealed runtime together. Physical-device operations require an administrator-controlled installation. The FUSE libraries remain host dependencies. Use ad-hoc signing for development and Developer ID signing and notarization for public releases.
