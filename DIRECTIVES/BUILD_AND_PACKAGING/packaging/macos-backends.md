# macOS app and DMG

Build on the arm64 Mac as the login user. Check the
[host tools and FUSE runtimes](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
and [DMG Python dependencies](../../ENVIRONMENT_SETUP/HOSTS.md#python-tools-for-dmg-builds).
Add the verified Python site only to the build subprocess. Keep it separate
from the system Python, the application payload and installed product commands.

Build VeraCrypt with `python tools/build/packaging/build-macos-backends.py --fuse-runtime macfuse`. Stage gocryptfs and CryFS with `tools/build/backends/build-folder-backends.py` and the private Java runtime with `tools/build/backends/build-cryptomator.py`. From the same checkout build the full artifact with `python tools/build/packaging/build-macos-dmg.py --folder-backends gocryptfs cryfs cryptomator`. Use the native tools and deployment target recorded in the builder manifests.

Include the [Btrfs and XFS guardian](../../ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md)
and [patched exFAT driver for CryFS](../../ENVIRONMENT_SETUP/native/macos/exfat-macfuse.md)
in the [release build](../BUILD.md#experimental-filesystems-and-companion-packages).
Users install and approve macFUSE and FUSE-T separately as needed.

Before signing, set the app directories to `0755` and the non-executable files to `0644`.
Keep the executable modes and the runtime links. Apply these changes only to the staged copy.
Record the expected modes in the build input manifest. Verify them on the mounted image and the detached copy.
The login user must be able to read the resources after an administrator copies the app.

Install the app by copying it off the mounted DMG before detaching the image. Keep the CLI, desktop, helper, private executables, notices and sealed runtime together. Physical-device operations require an administrator-controlled installation. The FUSE libraries remain host dependencies. Use ad-hoc signing for development and Developer ID signing and notarization for public releases.

The builder targets the active Rust architecture, derives the minimum
macOS version from the binaries, verifies the signature and image checksum
and writes a `.sha256` file. Set `CODESIGN_IDENTITY` for distribution
signing. Notarize the signed release separately.
https://developer.apple.com/developer-id/

## Application icon

The DMG builder uses the [verified icon exports](../README.md#application-icons)
at 16, 32, 128, 256 and 512 points, each at 1× and 2×. It runs `iconutil` to
assemble `Contents/Resources/Lurker.icns` and decodes all ten entries to
check their dimensions before signing. The bundle retains `org.lurker.desktop`.
Finder displays the bundled icon over the separate `dmg-background.tiff`.
