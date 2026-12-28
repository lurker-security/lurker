# macOS app and DMG

Build on the arm64 Mac as the login user. Check the
[host tools and FUSE runtimes](../../ENVIRONMENT_SETUP/HOSTS.md#macos-tools-and-fuse-runtimes)
and [DMG Python dependencies](../../ENVIRONMENT_SETUP/HOSTS.md#python-tools-for-dmg-builds).
Add the verified Python site only to the build subprocess. Keep it separate
from the system Python, the application payload and installed product commands.

Build VeraCrypt with `python tools/lurker-build/src/packaging/build-macos-backends.py --fuse-runtime macfuse`. Stage gocryptfs and CryFS with `tools/lurker-build/src/backends/build-folder-backends.py` and the private Java runtime with `tools/lurker-build/src/backends/build-cryptomator.py`. From the same checkout build the full artifact with `python tools/lurker-build/src/packaging/build-macos-dmg.py --folder-backends gocryptfs cryfs cryptomator`. Use the native tools and deployment target recorded in the builder manifests.

Include the [Btrfs and XFS guardian](../../ENVIRONMENT_SETUP/native/macos/lkl-macfuse.md)
and [patched exFAT driver for CryFS](../../ENVIRONMENT_SETUP/native/macos/exfat-macfuse.md)
in the [release build](../BUILD.md#select-release-inputs).
The full build requires both providers. Ship one DMG. On the user's Mac,
Apple images and APFS need neither provider. VeraCrypt uses macFUSE and
directory mounts use FUSE-T FSKit. The app audit checks each helper's
external library and rejects FUSE links on the desktop, CLI and helper
launcher. Users install and approve only the providers they need.

Keep the hardened runtime. The CLI and desktop load the user's installed
OpenSSL library for CMS. Sign both with the library validation exception.
Apply it again when signing the app, which signs the desktop executable.
This exception permits libraries from other signing teams. Keep library
validation on `lurker-helper`. The CMS loader checks the OpenSSL version.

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

## FUSE build inputs

Setup and release Build check the macFUSE 2, macFUSE 3 and FUSE-T library
paths before compilation. Only the two real directories `/usr/local/lib`
and `/usr/local/include` may belong to either root or the unprivileged
build account. Their ancestors and the libraries must belong to root.
Directories and regular files must deny group and other writes. A root-owned
`libfuse-t.dylib` alias may point directly to its versioned library in the
same directory. A failed prerequisite blocks the Mac. Permission errors
identify the path, observed UID, GID and mode, and the required access.

Native builders repeat the checks when using and staging the libraries.
This allowance applies only to build inputs. Runtime helpers and all
privileged operations still require administrator-controlled paths.

Setup and Build check the FUSE headers and pkg-config files. FUSE-T can
replace `/usr/local/lib/libfuse3.4.dylib` with its own library. If the
installed library lacks the native macFUSE 3 signature, the build host
needs the pinned macFUSE installer in Homebrew's Caskroom. The guardian
builder verifies the copied installer and extracted library against the
release hashes. It uses the
extracted headers and library for compilation and the library for the
unprivileged version check. It installs and packages neither. The guardian
still links to native macFUSE 3 at the absolute path above, which must be
available on the destination Mac.

## Application icon

The DMG builder uses the [verified icon exports](../README.md#application-icons)
at 16, 32, 128, 256 and 512 points, each at 1× and 2×. It runs `iconutil` to
assemble `Contents/Resources/Lurker.icns` and decodes all ten entries to
check their dimensions before signing. The bundle retains `org.lurker.desktop`.
Finder displays the bundled icon over the separate `dmg-background.tiff`.

## Separate OpenZFS creator package

Ship the signed, create-only utility alongside the DMG for users who create
OpenZFS filesystems. Build as the login user on the arm64 Mac with the
approved OpenZFSonOsX 2.4.1-p3 driver loaded, Xcode tools, GNU sed
(`gsed`), autoconf, automake, libtool, gettext, gawk and pkg-config.
Set `CODESIGN_IDENTITY` and `INSTALLER_SIGN_IDENTITY` to the release
team's Developer ID Application and Installer identities. Pass the same
team ID to the builder.

```sh
python tools/lurker-build/src/backends/build-macos-openzfs.py --team "$TEAM_ID" --cache "$CACHE" --output Lurker-OpenZFS.pkg
```

The builder pins source archives and local changes, builds only the
userspace zpool target with static OpenZFS, libintl and OpenSSL, and rejects
external dylibs and runtime search paths. It checks the signed binary against
the running driver. The package includes the build recipe, corresponding
source, patches, notices and a receipt binding the binary to its team and
source. Notarize the package and verify its installer signature and team
before administrator installation. Keep the native installation intact.

Only the OpenZFS caller can drain both internal diskutil pipes before
waiting. The local libdiskmgt patch does this for both plist queries.
The private zpool entry point bounds creation and owns its process group.
Recheck both changes at each upgrade. Run the POSIX stream and cancellation
tests, then repeat native Apple and VeraCrypt image creation, export, reopen
and normal close on disposable fixtures. Check large diskutil output,
interrupted creation, mismatched driver and signature rejection and a
clean final process, attachment, mount and pool inventory before release.
