# Build package interface

Select the Build operation with `./tools/lurker-test-suites/lurker_test.py all --build BUILD_ID`.
The default release directory is `DIR=/srv/build/lurker/workspace/packages/BUILD_ID`.
Build and QA read [separate site files](../../ENVIRONMENT_SETUP/INVENTORY.md#site-file).
Use the same SSH assignments and package roots in both. Neither command starts the other.
Use the [target profiles](../../ENVIRONMENT_SETUP/INVENTORY.md#target-profiles) for target IDs
and native identities. The [installation rules](../../TEST_SUITES/PACKAGE_INSTALLATION.md#candidate-reuse-across-runs)
apply after file selection.

## Directory layout

Use one directory per target under `DIR`.
Keep versioned native names when available. The names below are examples.
Use the target ID exactly, independent of the site SSH alias.

| Relative path | Payload |
| --- | --- |
| `archlinux/lurker.pkg.tar.zst` | Arch package |
| `debian/lurker.deb` | Debian package |
| `ubuntu/lurker.deb` | Ubuntu package |
| `fedora/lurker.rpm` | Fedora RPM |
| `opensuse/lurker.rpm` | openSUSE Leap RPM |
| `gentoo/lurker.gentoo.tar.gz` | [Portage repository and prebuilt distfile](linux-native-packaging.md#gentoo-portage) in one bundle |
| `freebsd/lurker.pkg` | FreeBSD package |
| `netbsd/lurker.tgz` | NetBSD package |
| `openbsd/lurker.tgz` | OpenBSD package |
| `dragonflybsd/lurker.pkg` | DragonFly BSD package |
| `macos/Lurker.dmg` | Disk image containing the app |

Build publishes each verified package and updates the manifest atomically.
A [retry](../BUILD.md#continue-an-incomplete-qualification)
includes verified packages from the previous operation. Each entry keeps
its original product commit. Use a fresh
output directory. Keep partial files outside the published tree. If a target
fails, omit its package and record the reason in the Build results. Keep
successful targets usable. Put any reports and logs outside the target
directories. QA never reads them to select files or decide results.

Record the target OS release or rolling distribution and runtime requirements
in the package metadata. Keep bundled revisions and checksums in its
component manifests. Reused packages retain their original metadata.

## Release manifest

Build publishes `DIR/manifest.json` on the coordinator. The final manifest includes
the selected Build ID and the original Build ID for each successful target.
An intermediate checkpoint cannot start QA. A retry can reuse an older local package.

Use UTF-8 JSON. This example shows the structure for one target. The length
and digest are examples. Compute both from the final package bytes.

```json
{
  "schema": 1,
  "build": "build-20261216T120000Z-0123456789abcdef0123456789abcdef",
  "origins": {"debian": "build-20261216T120000Z-0123456789abcdef0123456789abcdef"},
  "packages": {
    "debian": {
      "path": "debian/lurker.deb",
      "os": "Linux",
      "distribution": "debian",
      "arch": "x86_64",
      "version": "0.1.0",
      "bytes": 12345678,
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "product_commit": "0123456789abcdef0123456789abcdef01234567"
    }
  }
}
```

- Use exactly the fields shown. Use the target ID as the key. Write one
  entry per published target in target ID order. An empty map means that
  Build published no package. It cannot give a passing result.
- Use a relative POSIX path of the form `TARGET/FILENAME`. Use the OS,
  distribution and architecture names in the target profiles. Use `null`
  for the distribution outside Linux. Compare the native package architecture
  with the host convention, for example Debian `amd64` with Linux `x86_64`.
- Use the nonempty version string from the native package or app. Use a
  positive integer byte count and 64 lowercase hexadecimal digits for SHA-256.
  Build records the full resolved Git object ID in `product_commit`.
- Reject a malformed manifest before dispatch with exit 64. This includes
  invalid JSON, duplicate keys, an unsupported schema, invalid field names,
  types or encodings, unknown targets and unsafe paths. Never ignore a
  supplied manifest and retry discovery without it.

## QA selection and verification

The first two steps describe packages selected by Build ID.
For an explicit [per-host file](../../TEST_SUITES/COMMAND_CENTER.md#per-host-build-files),
the pilot instead [saves and transfers a private copy](../../TEST_SUITES/PACKAGE_INSTALLATION.md#candidate-reuse-across-runs)
to the assigned host. Steps 3–5 apply to every package.

1. Read the selected manifest. Match the Build ID and verify the files on the coordinator.
   Save the per-host origins, relative paths, sizes and SHA-256 values in the round inputs.
2. Each worker reads `packages/ORIGINAL_BUILD_ID/TARGET/FILENAME` under its own root.
   Reject links, traversal, absolute paths and special files. Do not copy or transfer the
   package for each round. Never select an alternate package or trigger a build.
3. Verify the local package against the recorded size and SHA-256 before installation.
   Inspect the native format, product identity, architecture, version,
   required files, runtime compatibility and applicable trust checks. Compare
   the available native metadata with the assignment and all declared values.
   A package format can omit the distribution or revision. In that case,
   retain the declared value as producer information and check the actual
   target and its dependencies. Do not claim independent verification of it.
   A suffix or checksum alone cannot prove compatibility or origin. Preserve
   the existing native ownership, signature and permission checks.
4. A missing, ambiguous, incompatible or changed input blocks work that needs
   that package. Record the exact reason. Continue valid targets.
   A failed product assertion after admission stays a failure.
5. Reuse the frozen bytes throughout the round, including B06 and recovery.
   Read no product checkout, Build log or Setup receipt. A retry of a
   manual package reads its original frozen assignment and saved copy.
   Use the [package reuse controls](../../TEST_SUITES/CONTROL_TESTS.md#planned-controls-for-candidate-reuse)
   to verify repeat use of the same release.
