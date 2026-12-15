# Portable package directory

With the version 2 site defaults, `lurker-build all` publishes
`DIR=/srv/build/lurker/packages/OPERATION_ID`. Pass this directory to
`lurker-test all --packages "$DIR"`. See [Build](../BUILD.md#outcome)
for the optional `--output` setting. Build writes the files. QA can
also read files from another producer. Neither command starts the other.
Use the [target profiles](../../ENVIRONMENT_SETUP/INVENTORY.md#target-profiles) for target IDs
and native identities. The [installation rules](../../TEST_SUITES/PACKAGE_INSTALLATION.md#candidate-reuse-across-runs)
apply after file selection.

## Directory layout

Use one directory per target directly under `DIR`. Put one package in each.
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

## Optional manifest

Build writes `DIR/manifest.json`. QA accepts the same directory without
this file. Moving the directory must preserve its use. A QA archive, host
evidence manifest or legacy `candidates-REVISION.json` cannot serve as this manifest.

Use UTF-8 JSON. This example shows the structure for one target. The length
and digest are examples. Compute both from the final package bytes.

```json
{
  "schema": 1,
  "packages": {
    "debian": {
      "path": "debian/lurker.deb",
      "os": "Linux",
      "distribution": "debian",
      "arch": "x86_64",
      "version": "0.1.0",
      "bytes": 12345678,
      "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "product_commit": null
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
  Build records the full resolved Git object ID in `product_commit`. An
  independent producer can use `null` for an unknown revision. Record an
  unknown revision if no reliable source provides it. Never infer it from HEAD.
- Reject a malformed manifest before dispatch with exit 64. This includes
  invalid JSON, duplicate keys, an unsupported schema, invalid field names,
  types or encodings, unknown targets and unsafe paths. Never ignore a
  supplied manifest and retry discovery without it.

## QA selection and verification

1. Freeze the planned hosts independently of package availability. If the
   manifest exists, use only its assignments. A missing entry leaves that
   target without a package. Without a manifest, inspect only the immediate
   files in each target directory. Require one unambiguous package of the
   target format. Never choose by date, directory order or version.
2. Accept only a regular file inside its assigned directory. Reject links,
   traversal, nested or absolute paths, and special files. Never search
   another target for a substitute. Freeze the exact selected bytes before
   dispatch. Record the relative path, length and SHA-256 per target.
   Compare the length and digest with the manifest when present.
3. Verify the assigned bytes again on the target before installation.
   Inspect the native format, product identity, architecture, version,
   required files, runtime compatibility and applicable trust checks. Compare
   the available native metadata with the assignment and all declared values.
   A package format can omit the distribution or revision. In that case,
   retain the declared value as producer information and check the actual
   target and its dependencies. Do not claim independent verification of it.
   A suffix or checksum alone cannot prove compatibility or origin. Preserve
   the existing native ownership, signature and permission checks.
4. A missing, ambiguous, incompatible or changed input blocks work that needs
   that package. Record the exact reason. Continue valid targets. A corrupt
   transfer after selection follows the [SSH recovery and error rules](../../TEST_SUITES/REPORT.md#recovery-and-final-results).
   A failed product assertion after admission stays a failure.
5. Reuse the frozen bytes throughout the round, including B06 and recovery.
   Read no product checkout, Build log, Setup receipt or prior QA run.
   Use the [package reuse controls](../../TEST_SUITES/CONTROL_TESTS.md#planned-controls-for-candidate-reuse)
   to verify both input modes.
