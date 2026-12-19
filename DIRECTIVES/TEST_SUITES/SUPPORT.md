# Filesystem support qualification benchmark

Use this functional acceptance benchmark in every filesystem testing round.
The end goal is that a user can install Lurker and its documented host
prerequisites, create encrypted storage with the selected filesystem, use it
read/write, close it normally and reopen it with the data intact.

## Scope and prerequisites

- Assess each applicable OS, filesystem, encryption backend and source kind.
  Record whether the filesystem is an inner filesystem or directory-vault
  backing storage. One passing backend does not qualify every combination.
- The README filesystem table lists the ordinary options for VeraCrypt or native OS disk/container
  encryption. Assess directory-vault backings separately; their engine-specific
  restrictions do not lower a disk/container filesystem cell. Routine packages,
  drivers, configuration and matching kernel modules are prerequisites, not
  filesystem limitations by themselves.
- Qualify the installed package on the [current stable target](../SPECS/DEVELOPMENT.md#release-targets).
  Record the actual kernel, tool and module versions, package origins and
  required OS settings. Check [driver eligibility](../SPECS/DEVELOPMENT.md#filesystem-sources)
  independently of whether the driver loads. Verify an upstream extension
  or patch through its documented installation path on the stock system.
  A working custom build left on a test machine gives no release credit.
- For [experimental cases](FILESYSTEMS.md), record the installation path,
  access mode, limitations and outcome on disposable data. Check read-only
  imports independently of creation and writes. A pass establishes that
  limited operation only. It does not remove an upstream warning.
- Repeat affected checks when a platform update changes the available
  operations or module compatibility. A test on one Linux distribution
  cannot qualify the other five. Missing optional prerequisites block
  only the cases that use them.
- Exclude combinations with demonstrated corruption or data loss until a
  fix passes the affected checks. Keep the exclusion specific to the failing
  combination.
- Use the [vault](../SPECS/CATALOGS/VAULTS.md) and [folder](../SPECS/CATALOGS/FOLDERS.md) profiles within the [support catalog](../SPECS/CATALOGS/README.md). A round's brief
  defines its host inventory, device samples and resource limits; it does not
  weaken this acceptance benchmark.

## Functional acceptance

1. **Create:** Encrypt the container/device and format its filesystem using the
   eligible native route. For directory encryption, qualify the backing
   filesystem separately and initialize the encrypted vault normally.
2. **Open:** Authenticate and prove that the expected filesystem is genuinely
   mounted read/write, with the correct source and native mount identity.
   This is the writable qualification benchmark. The ordinary mount action has
   no access-mode selector: use an eligible writable route when available,
   otherwise select the available reader automatically and enforce its access
   restriction at every applicable layer, without an additional warning, prompt
   or special notice. Creation still requires a writable route. Keep reader-only
   support documented separately; inability to create/write does not justify
   disabling it.
3. **Use:** Exercise directory and file creation, writes, reads, rename and
   deletion. Use a pinned payload and compare its hashes; verify actual caller
   identity where caller permissions are part of the route.
4. **Persist:** Check file/directory synchronization, close normally, reopen and
   verify original hashes. Append data, create another file, close/reopen again
   and verify the updated hashes. Respect the backend's checked drain/exit
   contract before detaching outer encryption.
5. **Permissions and features:** Check caller access, ownership and unrelated-user
   denial where supported. Briefly check journaling, CoW and ACL capabilities
   where relevant; record supported, unsupported, unknown or not applicable
   with the observation. This is not exhaustive filesystem certification.
6. **Lifecycle:** Exercise ordinary VM reboot persistence and relevant busy-close,
   wrong-credential, duplicate/aliased-source, overwrite and failure/recovery
   cases. Scope SQLite WAL, full-storage, injected I/O errors and crash tests to
   the affected behavior. Do not equate an orderly reboot with abrupt failure.

Test file fixtures before assigned devices. On the physical Mac, use the additional close and reopen checks. Keep USB tests deferred under the [physical Mac safeguards](SCOPE.md#protect-the-physical-mac).

Run the actual CLI and desktop/helper paths required by the round. Keep native
tool controls, development binaries, staged artifacts and installed-package
qualification distinct. If a failure may be upstream, compare the unmodified
pinned upstream workflow under equivalent conditions before assigning cause.

## Evidence and availability labels

A qualification result must identify the source/artifact, host, prerequisite,
filesystem/backend/source-kind roles, expected/observed outcome, commands/raw
logs, payload hashes and cleanup. Use the suite evidence contract for all outcomes.

| Availability | Meaning |
| --- | --- |
| Qualified | The actual Lurker workflow passed within its recorded scope. |
| Conditional | The workflow passed with a material filesystem-feature or disk-backend restriction. Routine host prerequisites alone do not make a cell conditional. |
| Incomplete | An eligible route exists, but implementation or qualification remains. |
| Unavailable | No eligible complete native Create + Read/Write route was identified in the recorded assessment. |
| Not applicable | The backend/source-kind combination does not apply; state why. |

An available formatter, compiled driver, successful mount, readable image or
imported filesystem seed alone does not qualify the full workflow. Read-only
access and inability to create/format remain capability limitations, not product
modes or full passes. Synthetic controls and primitive tests do not establish
real mounted-storage support. Manual repair, force, custom reconciliation and
test-only cleanup must not become ordinary-close or automatic-recovery passes.


Keep the published filesystem capability assessment separate from the verdict of an individual test round. A missing receipt cannot establish a functional regression or change an assessed capability ceiling.
