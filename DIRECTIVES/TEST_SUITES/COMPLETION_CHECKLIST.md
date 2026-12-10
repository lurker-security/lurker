# Completion checklist for Environment Setup and Test Suites

Start with one stock Debian guest. Use the operator's SSH connection and login account with passwordless sudo. Run setup, build the DEB, install it, test the installed CLI, and restore the initial package state. Use this run to verify the handoff between the two tools. Then repeat on FreeBSD and arm64 macOS before extending qualification to the remaining hosts.

The checklist describes work open at suite revision `ebc749ae`. A checkbox applies to the full item. Some items already have working code or a passing result on one host. Reuse that evidence when its revision and scope match. Keep run logs and private site files outside Git.

## Goal 1 — Environment Setup

The independent `lurker-env` tool has eleven host profiles and the commands `inspect`, `apply`, and `verify`. Earlier Debian tests preserved a developer edit, repeated setup with zero changes, and restored a missing package. Use the [setup implementation plan](../ENVIRONMENT_SETUP/IMPLEMENTATION_PLAN.md) and [host and packaging specifications](../ENVIRONMENT_SETUP/README.md) to close the following items.

### Host work

| Host | Work and acceptance |
| --- | --- |
| Debian | Stock setup, repeat, repair, SSH recovery, and DEB installation passed. Verify `20261210T065038Z-2ec923fa` lists missing matching headers, UFS, HAMMER2, ZFS, GnuPG post-quantum support, and CMS ML-KEM-768 and ML-KEM-1024. These capabilities affect the cases that use them. |
| Ubuntu | The stock DEB cycle passed. Setup `20261210T064758Z-28778bcd` lists missing HAMMER2 and GnuPG post-quantum support. Verify the remaining tests that use these capabilities. |
| Arch Linux | The stock package cycle passed. Setup `20261210T064758Z-d6e586c9` verified matching kernel headers. It lists missing HAMMER2, ZFS, and GnuPG post-quantum support. |
| Fedora | The stock RPM cycle passed. Setup `20261210T070954Z-c011e043` lists missing matching kernel headers, UFS, HAMMER2, ZFS, and GnuPG post-quantum support. |
| openSUSE | The stock Leap RPM cycle passed. Setup `20261210T063807Z-dfd2961c` lists missing UFS, HAMMER2, ZFS, GnuPG post-quantum support, and CMS ML-KEM-768 and ML-KEM-1024. |
| Gentoo | The stock Portage package cycle passed. Stock UFS write support is unavailable. The standing host has writable UFS and needs more free space for a fresh release build. D06 remains open. |
| FreeBSD | Stock setup `20261210T063806Z-7f6d0fbb` passed. The native package built and installed after the lab administrator supplied more root filesystem space. Earlier attempts correctly stopped at the capacity check. |
| NetBSD | Stock bootstrap and repeat setup passed. The native package installed and the standing CryFS R02 case used native FUSE. The complete platform evidence remains open. |
| OpenBSD | Stock setup passed. Native packaging still stops at B04. The stock package rejects its `libffi` dependency. The standing build stopped when the compiler ran out of memory. |
| DragonFly BSD | The stock native package cycle passed. Setup `20261210T070449Z-1172aacc` lists missing CMS ML-KEM-768 and ML-KEM-1024. The standing native build still needs the required runtime license for `fusefs-libs`. |
| arm64 macOS | The standing DMG cycle passed. On a clean Mac, verify Xcode tools, Homebrew, FUSE components, the graphical login, and operator approvals. The clean Mac check remains open. |

### Acceptance for another operator's hosts

- [x] Install the tool outside the product checkout. Use an external site file, different SSH aliases, login accounts, tool paths, and remote roots. Transfer a local product commit that is absent from the Git server. Verify the commit and tree on the host.
- [ ] For each supported release, record the stock image identity, first setup, repeat setup, and verification result. The repeat must make zero configuration changes and preserve the developer's branch and local edits. Test initial installation of Git and Python where the stock image permits.
- [x] Check recovery on a disposable guest. Remove a managed prerequisite. Verify that setup detects and restores it. Interrupt SSH after an installation starts. Resume the original operation and verify that the installer ran once.
- [ ] Verify capacity errors. Report the affected filesystem, required space, and available space. Stop the affected operation. The host administrator supplies the space. Keep VM disk expansion and partition changes outside both public tools.
- [x] Verify the [host administration boundary](../ENVIRONMENT_SETUP/IMPLEMENTATION_PLAN.md#host-administration-boundary). Run setup and a test pilot as an ordinary user on a coordinator with the [listed requirements](../ENVIRONMENT_SETUP/COMMON.md#coordinator-requirements). Use SSH and passwordless sudo for target access. Keep any VM creation or disk resizing by a lab agent separate from the public commands.
- [ ] Bind the setup record to the host, boot, profile, tool versions, and product revision. Record what changed and which capabilities are available. Link the record to the native package result from Goal 2.

Stock Debian setup `20261210T051056Z-a5a5faaa` used suite `bb8c40c2` from an external installation. It used a different SSH alias and separate remote roots. Setup transferred local commit `2950c8e7` and verified its original tree. The lab closed the SSH connection while the package installer was active. The resumed command used the same operation ID. The native package log recorded one installation of the missing `bc` package. Repeat setup `20261210T052655Z-43579630` made zero changes. It preserved the local branch and the edited file. Verify `20261210T052712Z-c5bf5beb` also made zero changes. The receipts identify unavailable kernel and encryption capabilities. Eleven-host acceptance remains open.

Setup `20261210T053039Z-4e7453f6` used explicit `/bin/git` and `/bin/python3` paths from the external site file. The operator used an ordinary coordinator account and a different target login. Pilot `pilot-20261210T053057Z-dab8deee` used the same setup record and private product commit. The native DEB build, install, B06 package restore, S01, and E01 passed. All eight cases passed in total. The target released its host lock. The developer branch and the edited file remained intact. Offline replay reproduced all seven report files.

The Debian operator used the documented coordinator tools and target SSH access with passwordless sudo. The FreeBSD capacity test stopped when the host had too little space. The lab administrator supplied more space outside the two commands.

The lab then removed only `bc` on the same disposable Debian guest. Setup `20261210T064948Z-a1163966` detected the missing package and restored version `1.07.1-4`. Verify `20261210T065038Z-2ec923fa` made zero changes. The developer branch, edited file, and private commit stayed the same. The recorded optional kernel and encryption prerequisites remain open.

**Completion condition.** An operator with the documented starting system can obtain an editable clone, prepare build and packaging tools, repeat setup safely, and identify each outstanding prerequisite. Each of the eleven profiles has release evidence or an explicit outstanding item.

## Goal 2 — Test Suites

Development pilots, collection, and offline reports already work. At suite revision `c2f7b42c`, `--suite implemented` selects 351 case keys. The full set of development selections registers 1088 unique keys. It includes S03, S04, R01, and V08 on all eleven hosts, all 30 required R02 routes, all ten configured-close R04 routes, six Linux R06 routes, the R07 CryFS route on each host, and all 25 required R08 keys. Each Linux host has an L04 kernel NTFS route, V01 file routes for NTFS, exFAT, and UFS2 in LUKS1 and LUKS2, V02 routes for three directory engines on each of Btrfs, ext4, XFS, exFAT, NTFS, and UFS2, and an L07 Wayland route. Linux L05 covers LUKS2 and the three directory engines on UFS2. Linux V04–V07 cover the three directory engines on the default Btrfs backing. BSD V04–V07 each cover nine default directory routes. The BSD file selection includes two V04, four V05, four V06, and eight V07 routes. V09 includes the gocryptfs and Cryptomator create profiles on Linux, FreeBSD, and DragonFly BSD. Native results remain open for some routes. OpenBSD still needs a successful native package installation. The shared Mac policy blocks the planned negative tests for R07, R08, and V04–V08. The full qualification command still needs its complete catalog. See the [suite implementation plan](IMPLEMENTATION_PLAN.md) and [round procedure](ROUND.md).

### Build, install, and restore

- [x] Complete B01–B06 on stock Debian. Pilot `pilot-20261209T185605Z-42ee8e5d` passed all nine cases, including the Rust workspace and source-script checks, the full DEB build and install, S01, E01, D02, and package restoration. It used product `782f51a6` and suite `6bdb63d1`.
- [x] Complete B01–B06, S01, and E01 on stock FreeBSD. Pilot `pilot-20261209T200317Z-a789c455` passed all twelve cases, including the three F01 profiles and the sealed APFS V03 reader. It restored the initial package state. It used product `ff6bfb9f` and suite `247db819`.
- [x] Complete B01–B06, S01, and E01 on the standing arm64 Mac. Pilot `pilot-20261209T173440Z-bdbb9edc` passed all eight cases. It detached the DMG, checked the installed copy, and restored the initial package state. It used product `ff6bfb9f` and suite `d32aa923`.
- [ ] Complete the normal package cycle on OpenBSD. Record the package digest, installed executable paths, case results, and final package state. Keep every result tied to its product and suite revisions.
- [ ] Fix defects in the suite scripts. Report application defects against the tested Lurker revision. Keep a missing prerequisite, a failed product assertion, and invalid evidence distinct in the report.

The following pilots passed B01–B06, S01, and E01. Use each round's package and cleanup records for the full evidence.

| Host | Pilot | Product | Suite |
| --- | --- | --- | --- |
| Arch Linux | `pilot-20261209T192516Z-de50906d` | `37e41152` | `8fc049f9` |
| Ubuntu | `pilot-20261209T183756Z-0b84b582` | `1eed894b` | `f867e38f` |
| Fedora | `pilot-20261209T190538Z-729b0666` | `63b6c378` | `8a3e9ddd` |
| openSUSE | `pilot-20261209T183951Z-edd1ec28` | `a9086a00` | `f4bab041` |
| DragonFly BSD | `pilot-20261209T183914Z-2d681928` | `223bfa40` | `f867e38f` |
| NetBSD | `pilot-20261209T193216Z-a742749b` | `29af1edf` | `22e9fc2b` |
| Gentoo | `pilot-20261209T194948Z-fec820e6` | `40e3d9d9` | `29d54274` |

The Gentoo package cycle passed. D06 remains open. The stock kernel has UFS write support disabled. The standing host has writable UFS and insufficient free space for a fresh release build.

Stock OpenBSD pilot `pilot-20261209T173417Z-4b4f8731` used product `d05832e0` and suite `78fa50cf`. The Rust release build completed. During B04, the private VeraCrypt build used wxWidgets with Secret Service support. This added a runtime dependency chain through `libsecret` and GLib to `/usr/local/lib/libffi.so.2.7`. The product packaging check refused that path. B05, B06, and the installed cases stayed blocked. The host released its lock with clean state. A separate configure check with `--disable-secretstore` removed the Secret Service link flags. The full native package cycle remains open.

Stock OpenBSD pilot `pilot-20261210T012406Z-af22acdc` used product `f90f32c3` and suite `400facfd`. B04 stopped before the build because the CryFS build requires `uv`. B02 and B03 also recorded separate failures in the product source tests. The host released its lock with clean state. Suite `af87536e` adds `uv` to OpenBSD setup. Stock Apply verified native `uv` version `0.13.4` on the same guest.

Stock OpenBSD repeat `pilot-20261210T021923Z-025fcf3a` used the same product and suite `af87536e`. Setup passed with `uv`. B04 built the Rust release and then stopped when product packaging rejected `/usr/local/lib/libffi.so.2.7` for VeraCrypt. B02 and B03 again failed in the product source tests. The result contains two passes, three failures, and six blocked cases. The host released its lock. Offline replay reproduced all seven report files.

### Installed application cases

| Cases | Work and acceptance |
| --- | --- |
| S01–S04, S08 | Run help, helper protocol, keyfile, and passphrase checks on the applicable installed packages. Verify the registered CLI and helper storage tests on each host. Check creation, mount identity, writes, close, reopen, and final release. |
| S05 | Check the installed desktop window and its normal close. Run the native Mac window variant on an approved graphical session. **OCR is deferred.** Keep font readability marked **unverified**. A window-only pass leaves full S05 acceptance open. |
| S06–S07 | Extend installed desktop coverage beyond the passing Arch pilot. Use scripted input to create, unlock, lock, reopen, and cancel. Verify the helper identity, mounted bytes, and the result of unequal password confirmation. Apply the site's restrictions to negative cases. |
| E01–E08 | Verify installed age, GnuPG, and OpenSSL encryption and decryption with the specified passphrases, recipients, shared keys, and combinations. Compare restored bytes with the fixed input. |
| E09–E11 | Test existing output files, truncated ciphertext, and missing optional encryption tools. Verify preserved files and expected errors for each backend. Record a policy block for prohibited negative tests on the physical Mac. |

Use the [frontend cases](FRONTENDS.md) and [file-encryption cases](FILE_CRYPTO.md) for the exact actions and expected results.

Standing Arch pilot `pilot-20261209T204623Z-332ab69b` passed 18 cases. GnuPG E03, E04, E05, E09, and E10 restored the expected bytes with file mode `0644`. The cases require `0600`. The pilot restored the initial package state. It used product `37e41152` and suite `5de908ab`.

Stock Fedora file pilot `pilot-20261209T212250Z-0e308033` passed 21 cases with product `63b6c378` and suite `f3259401`. GnuPG E03, E09, and E10 passed after the suite checked the private parent directory. E04 and E05 remain blocked because the installed GnuPG lacks the required post-quantum recipient support. The pilot restored the package state and released the host lock. Offline replay matched the published report files.

### Storage and application recovery

| Cases | Work and acceptance |
| --- | --- |
| V01–V02 | Cover each specified backend, filesystem, source, and privilege mode. Identify the decrypted device and inner filesystem for disk encryption. Prove that directory encryption uses plain backing. Write, rename, move, close, reopen, append, and verify final hashes and access rights. |
| V03 | Prepare repeatable APFS, XFS, and compatible ext4 seed images. Record the formatter settings, layout, size, and hash. Test APFS on FreeBSD and OpenBSD, and XFS and ext4 on OpenBSD. Check read-only mount flags, expected bytes, and a refused write. |
| V04–V08 | Test wrong credentials, duplicate opens through source aliases, a busy mount, an existing destination, and invalid mount or filesystem options. Verify that each refusal preserves the original data and resources. |
| V09–V10 | Inspect encryption metadata for each specified cipher and credential. On assigned disposable guests, reboot normally with the test vault open. Reopen it and verify the committed data. Exclude the shared Mac from reboot cases. |
| R01 | Verify the registered SQLite case on each default native file backend. Commit one row in the vault, close and reopen, commit a second row, then close and reopen again. Verify both rows in order, check database integrity, and release the native fixture. |
| R02–R05 | Verify atomic replacement of preferences, loss of an identified directory worker, normal and busy session close, and close timeout. Check retained data, process state, and the expected exit status. |
| R06–R08 | Verify the Linux R06 routes and add native desktop and CLI handoff cases on BSD and macOS. Reopen a CLI-created vault from the desktop and verify its updated contents through the CLI. Verify the registered tests for spaces and Unicode in passwords, cancellation, identical binary keyfiles, and changed keyfiles. |

Use the [storage cases](STORAGE.md), [fixtures](FIXTURES.md), and [regression cases](REGRESSION.md). Assign a disposable resource before any device operation. Check its identity before each change.

Stock Arch pilot `pilot-20261209T213041Z-63990c7b` passed all 14 cases with product `37e41152` and suite `44eb5e8c`. It passed the LUKS1 file lifecycle on Btrfs, ext4, and XFS. On Btrfs it also passed the wrong-credential, duplicate-open, and busy-close checks. It restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Debian pilot `pilot-20261209T212946Z-7d8e2efc` passed all nine cases, including the V01 LUKS2/ext4 file lifecycle. It restored the initial package state and released the host lock. It used product `782f51a6` and suite `0e8f183b`. Offline replay reproduced all seven report files.

Stock openSUSE pilot `pilot-20261209T204811Z-27a2810d` passed all nine cases, including the V01 LUKS2/XFS file lifecycle. It restored the initial package state and released the host lock. It used product `a9086a00` and suite `ef589952`. Offline replay reproduced all seven report files.

Its repeat, `pilot-20261209T212009Z-43c51212`, used the same host boot, setup, tools, revisions, and fixture hashes. All nine verdicts and all required observations matched. Both runs restored the package and released the host lock. The rebuilt RPM had a different digest. Offline replay of the repeat reproduced all seven report files.

Three stock Fedora pilots passed all nine planned cases per run with product `63b6c378` and suite `8a3e9ddd`. D04 passed the 14 UFS2 namespace actions in `pilot-20261209T190538Z-729b0666`. The L05 file case verified five reopened hashes and three driver shutdowns in `pilot-20261209T193836Z-5127b9eb`. SQLite R01 verified both committed rows after reopen in `pilot-20261209T204911Z-9036cca7`. Each run restored the package state, released the host lock, and reproduced the report files offline. The L05 directory cases remain open.

Standing NetBSD pilot `pilot-20261209T202036Z-773d2b68` passed the V09 CGD metadata case and nine other cases. N03 and N04 remained blocked. The host socket buffer limit was 262144 bytes. Both cases require 4194304 bytes. The pilot restored the initial package state and released the host lock. It used product `29af1edf` and suite `64f3faaf`. Offline replay reproduced all seven report files.

Standing Mac pilot `pilot-20261209T234625Z-9447998b` used product `ff6bfb9f` and suite `ce2d5dcc`. It passed eight cases. The three R02 cases passed APFS backing and FSKit mount checks, then failed the first preferences file count. The pilot released all three mounts and the host lock. Earlier native payload runs recorded AppleDouble metadata on the same three directory engines. Suite `9b81f583` checks valid sidecars for the two published files.

Standing Mac pilot `pilot-20261210T001144Z-2de71d1f` used the same product `ff6bfb9f` and suite `9b81f583`. It passed all eleven cases, including R02 on gocryptfs, CryFS, and Cryptomator. Each R02 case verified two published files, the expected hash after each preferences write, the unchanged sentinel hash, and the two permitted AppleDouble sidecars. It restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Repeat pilot `pilot-20261210T003844Z-c9555cf0` used the same Mac boot, setup record, tools, product, suite, and fixture lock. All eleven verdicts matched. The three R02 cases recorded the same file hashes, file counts, AppleDouble names, and sync results. The repeat restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Standing Mac pilot `pilot-20261210T035809Z-400f76fa` used product `ff6bfb9f` and suite `15c27ce2`. The R08 file-backed VeraCrypt case passed. The identical keyfile copy opened the exFAT vault twice. The payload matched, both closes released the mount, and the keyfiles stayed the same. R07 passed on CryFS. The pilot recorded twelve passes and three blocks. Two blocks record the shared Mac policy. The missing pinned Bitcoin PDF blocked E01. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Standing Mac pilot `pilot-20261210T043615Z-b4fbb412` used product `ff6bfb9f` and suite `ef4ebf0f`. S03 and S04 created and opened the encrypted APFS images. Both failed before the first write. The command log and the payload worker tried to create the same directory. The suite closed both images, restored the package state, and released the host lock. Eight cases passed. Offline replay reproduced all seven report files. Suite `86fd633d` gives the worker a different command directory.

Standing Mac repeat `pilot-20261210T045929Z-5189fb49` used the same product and suite `86fd633d`. All ten cases passed. S03 and S04 each verified the original encrypted APFS image, three opens, the mounted namespace operations, the final file hashes, and normal release. The installed helper also returned the expected private JSON results. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Standing Mac pilot `pilot-20261210T052055Z-47fc6072` used product `ff6bfb9f` and suite `86fd633d`. R01 recovered the two committed SQLite rows from the original encrypted APFS image. The database and directory kept their inode identities. The case verified database integrity and normal connection and vault close. Fourteen cases passed. The two blocks record the shared Mac policy for the R07 and R08 negative tests. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Standing Mac pilot `pilot-20261210T074318Z-113736fe` used product `ff6bfb9f` and suite `f911cfe0`. Eight ordinary cases passed. The report recorded the shared Mac policy for all 25 planned V04–V08 cases before fixture creation. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T002513Z-fc51ee93` used product `63b6c378` and suite `e0ae7b45`. R02 passed on gocryptfs, CryFS, and Cryptomator. Each case verified the two preferences writes, the unchanged sentinel, and the final file count on the original Btrfs backing. Ten cases passed. E01 was blocked because the pinned Bitcoin PDF was absent. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Arch pilot `pilot-20261210T004440Z-3bf12d0e` used product `37e41152` and suite `2cb8a9cf`. It verified R03 worker loss and recovery on gocryptfs and CryFS. The Cryptomator case reopened the vault after the worker stopped. SQLite then reported that it could not open the database. The suite had saved the committed database and WAL bytes before this check. Twelve cases passed and one failed. The pilot restored the initial package state, released the host lock, and reproduced its reports offline.

Stock Arch pilot `pilot-20261210T011152Z-4713138a` used the same product `37e41152` and suite `257cacb7`. R04 passed. The configured close refused the busy mount. The source, mount, and payload remained the same. After the test process left the mount, the same command exited zero without a prompt and released the native resources. Thirteen of fourteen cases passed. Cryptomator again failed R03 at the SQLite open. The pilot restored the initial package state, released the host lock, and reproduced its reports offline.

Standing Arch pilot `pilot-20261210T031449Z-e8f0f116` used product `37e41152` and suite `24ae8324`. R07 passed on CryFS. The password with spaces and Unicode opened the vault. The trimmed and empty passwords failed. The cancelled create left no vault. Fourteen cases passed. The Cryptomator worker-loss case failed R03. The pilot restored the initial package state, released the host lock, and reproduced all seven report files offline.

Standing Arch pilot `pilot-20261210T045212Z-6cccf0a7` used product `37e41152` and suite `38072a94`. R06 created, wrote to, and closed the CLI vault. The X11 startup query timed out before the script started the desktop. The report retained the display and the closed vault fixture. The lab verified and removed both, restored the initial package state, and released the host lock. Offline replay reproduced all seven report files. Suites `5c72a09d` and `aaaea0de` correct the startup wait and cleanup of a closed fixture when the desktop has yet to start.

Standing Arch repeat `pilot-20261210T052751Z-fb9aed2a` used product `37e41152` and suite `aaaea0de`. R06 passed. The installed desktop opened the original CLI vault, read the expected files, and wrote the second-phase data. The CLI reopened the same vault and verified all five hashes. Eighteen cases passed. The separate Cryptomator R03 case failed at the SQLite open. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T005333Z-d9f585a4` used product `63b6c378` and suite `87c01e3b`. Ten cases passed, three failed, and one was blocked. Cryptomator reproduced the R03 SQLite open failure. The R04 script also tried to read `sudo`, which the login user could only execute. R04 stopped before it requested the configured close. The lab verified and released the original test mount, restored the initial package state, and released the host lock. Suite `1aaffd7b` checks permission to execute `sudo`. The original report remains available for offline replay.

The Fedora repeat `pilot-20261210T012914Z-a15d7fd5` used the same product and suite `1aaffd7b`. R04 passed the busy refusal and the later close with no prompt. Thirteen of fourteen cases passed. The Cryptomator R03 case still failed at SQLite open. The pilot restored the initial package state and released the lock. Offline replay reproduced the report.

Stock Fedora pilot `pilot-20261210T032811Z-93a00022` used product `63b6c378` and suite `af12bfb1`. R08 passed on LUKS and LUKS1. The identical copy opened each vault. The changed keyfile gave the native authentication refusal with exit code 1. It left no mount and did not change the encrypted image. Sixteen cases passed. Cryptomator failed R03. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora repeat `pilot-20261210T041032Z-b37d582b` used the same product and suite `2d1ca859`. R08 passed on LUKS, LUKS1, and VeraCrypt. The VeraCrypt case verified the source file, kernel mapper, Btrfs mount, and recovered payload. The changed keyfile gave the expected native authentication refusal. The encrypted image stayed the same and the identical copy reopened it. Seventeen cases passed. Cryptomator again failed R03 at SQLite open. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T050822Z-30d47d2c` used product `63b6c378` and suite `bb8c40c2`. Setup installed `ntfsprogs`. All nine pilot cases passed. L04 used the writable kernel `ntfs3` driver, verified the original LUKS2 and NTFS source chain, and checked all mounted payload phases. The owner read the expected file bytes. The unrelated account received `EACCES` for each of four access attempts on each open. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Stock Ubuntu pilot `pilot-20261210T054202Z-145634f1` used product `1eed894b` and suite `74f72b90`. All ten cases passed. L04 and V01 each verified the original LUKS2 mapper, native NTFS volume, caller access, and exact files after three opens. The V01 case also recorded the optional filesystem features. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora repeat `pilot-20261210T054327Z-814dff67` used product `63b6c378` and suite `d1f21426`. All eleven cases passed. The two V01 cases verified the full native NTFS lifecycle separately in LUKS1 and LUKS2. L04 passed again. The pilot restored the initial package and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T055625Z-ea1e1189` used product `63b6c378` and suite `960291c1`. All ten cases passed. The two V01 cases verified exFAT on native LUKS1 and LUKS2 mappers. Each case preserved the exFAT volume serial through three opens, verified the file hashes, and checked access for the owner and an unrelated account. The journal, copy-on-write, and ACL observations were unsupported. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock openSUSE pilot `pilot-20261210T060659Z-90214731` used product `a9086a00` and suite `35902634`. All eleven cases passed. CryFS, gocryptfs, and Cryptomator each passed V02 on verified Btrfs backing. Each case verified all namespace actions and five final hashes, denied access to the unrelated account, and released the backing image. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Arch pilot `pilot-20261210T061543Z-9d9b4c08` used product `37e41152` and suite `780453e3`. Fourteen cases passed, including all six V02 cases on Btrfs and XFS backing. Three ext4 cases stopped before fixture creation because the suite rejected the system formatter's hard links. Suite `cb811634` accepts hard links to the protected system formatter and requests ext4 explicitly. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T062807Z-99e86c94` used product `63b6c378` and suite `f1ca50e0`. Twenty-three cases passed, including all nine V04–V06 directory cases. Each engine refused a wrong passphrase and duplicate opens. Each refused to close a busy mount, then closed after the process left. The three ext4 lifecycle cases stopped at the same formatter check as Arch. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

The Arch repeat `pilot-20261210T064818Z-09345800` used the same product and suite `b650e559`. Twenty-three cases passed. Three ext4 cases passed the first formatter check and failed when the command runner rejected the same system hard links. Suite `ca96ae67` permits the protected formatter's hard links in both checks. The fourth failure was the gocryptfs V09 metadata read. The pilot restored the package state and released the host lock. Offline replay reproduced all seven report files.

Stock openSUSE pilot `pilot-20261210T063824Z-3058b4fc` used the same product and suite `336ca403`. Twenty-three cases passed and three ext4 cases stopped at the formatter check. The V09 gocryptfs case failed because the metadata reader needed permission to list a parent directory. Suite `c8176f59` opens the parent for traversal and keeps its existing access permissions. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora repeat `pilot-20261210T070323Z-41c2f09b` used product `63b6c378` and suite `4e2075dd`. Twenty-three cases passed. All three ext4 cases failed at the formatter command. The two V09 cases failed at the metadata read. Suite `ca96ae67` corrects the formatter command check. Suite `054146e1` reads metadata through the original, verified backing directory on Linux and BSD. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T071011Z-6cdcca35` used product `63b6c378` and suite `c8176f59`. Both directory V09 cases passed. The V02 exFAT cases passed for CryFS and gocryptfs. Cryptomator stopped at the first file write on exFAT. All three ext4 cases still failed with the earlier formatter check. Twenty-seven cases passed. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Arch repeat `pilot-20261210T072145Z-a0bf44b6` used product `37e41152` and suite `ca96ae67`. All three ext4 V02 cases and both V09 cases passed. Cryptomator again stopped at the first file write on exFAT. Three NTFS cases were blocked because `mkntfs` was absent. Setup `5ec59cbd` adds the Arch formatter package. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock openSUSE repeat `pilot-20261210T073536Z-267859fb` used product `a9086a00` and suite `eedd0907`. All ten cases passed. Both V09 readers verified the native create profile through the original private backing directory. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Ubuntu pilot `pilot-20261210T062031Z-af60ac04` used product `1eed894b` and suite `5b9f7709`. Twelve cases passed. Three V07 directory cases stopped because the suite rejected the system's `sudo` symlink. Suite `b650e559` verifies the protected executable at the end of that link. All 15 cases passed on repeat `pilot-20261210T064817Z-c11ba8a2`. An SSH timeout interrupted collection. A second collection read the original worker's results and published revision 2. The pilot restored the initial package state, and offline replay reproduced all seven revision 2 report files.

Stock Ubuntu pilot `pilot-20261210T071945Z-f2a88ae6` used product `1eed894b` and suite `47c19fe4`. The native NTFS driver gave the new root mode `0777`. The suite refused the backing and retained the original mount and package for recovery. Ten cases passed, two failed, and twenty-two were blocked. The lab verified the original image and loop device, retired the mount, restored the package state, and released the host lock. Offline replay reproduced all seven files from the original report. Suites `8b8f0ba2` and `15eb34a1` set and verify private permissions before the test can use the backing. The native component repeat verified mode `0700` and the original owner on the root and data directory, then verified loop release.

The storage filesystem for the lab hypervisor ran out of space during the Ubuntu, Fedora, NetBSD, and FreeBSD pilots. The hypervisor paused their guests, and the first reports recorded the results as missing. The lab administrator supplied space outside the setup and test commands and resumed the original guests. The later collections used the original round IDs and kept revision 1 unchanged.

Stock Ubuntu repeat `pilot-20261210T075541Z-d2a37ed3` used product `1eed894b` and suite `15eb34a1`. Thirteen cases passed. CryFS and gocryptfs passed V02 on native NTFS backing. Cryptomator failed when the first file read differed from its original file observation. The lab recovered the original results in revision 2. The worker restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora repeat `pilot-20261210T075543Z-bd3cc1c5` used product `63b6c378` and suite `15eb34a1`. Twelve cases passed. CryFS and gocryptfs passed V02 on exFAT. Cryptomator again failed the first file read. Suite `3913ac59` records the file length and identities from that check. The lab recovered the original results in revision 2. The worker restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock Fedora pilot `pilot-20261210T082903Z-c24a6ece` used the same product and suite `3913ac59`. Twelve cases passed and the Cryptomator V02 case failed. The first read returned all 184292 bytes. The held descriptor and the path gave the same inode, owner, mode, link count, byte count, and change time. Both reported a modification time 1416032 ns lower than the first observation. Suite `29092245` checks one new read from the same descriptor after this type of timestamp refresh. The new read must give identical bytes and stable metadata. The original worker restored the package state and the offline replay reproduced all seven report files.

Stock Fedora repeat `pilot-20261210T085900Z-dfa8e94d` used the same product and suite `29092245`. All thirteen cases passed. Cryptomator passed the V02 file operations, namespace checks, unrelated account check, and final hashes on exFAT. The worker restored the package state. Offline replay reproduced all seven report files.

Stock Arch pilot `pilot-20261210T080754Z-85ce3ae7` used product `37e41152` and suite `5ec59cbd`. Setup installed the Arch `mkntfs` provider. The LUKS1 and LUKS2 file cases passed with the native NTFS driver. CryFS and gocryptfs passed the directory V02 case. Cryptomator failed the first file read. A third collection recovered all fourteen original results, with thirteen passes and one failure. The worker restored the package state and released its lock. Offline replay reproduced all seven files from revision 3. The first report kept its recorded digests.

Stock Fedora pilot `pilot-20261210T080956Z-ae64624f` used product `63b6c378` and suite `07e3fc77`. The LUKS2 UFS2 L05 namespace case passed. The V01 case verified payload and caller access, then failed while it tried to record the optional filesystem features. The lab recovered nine passes and one failure from the original worker. Cleanup restored the package state and released the lock. Offline replay reproduced all seven files from revision 2. Suite `50d27cef` keeps the feature probe files linked until the checks finish. A native repeat is in progress.

An openSUSE component check verified writable UFS2 on the private image and read its superblock. A write to an unlinked probe inode returned error 22. The linked probe passed write and read. The later check for suite `8f30be68` prepared its own image, wrote and read data as the login user, and verified release of the original driver and image.

Fedora pilot `pilot-20261210T085431Z-ff05989d` and Debian pilot `pilot-20261210T083031Z-22021b2d` stopped during LUKS1 UFS2 admission. The native observer still rejected that combination. The lab verified that both workers had released their original LUKS2 UFS2 fixtures. It restored their recorded package state and released both locks. Their original reports keep the results missing. Suite `d4208947` admits UFS2 with the LUKS1 header and mapper checks. Repeats are in progress.

Stock FreeBSD pilot `pilot-20261210T004110Z-4796cf18` used product `ff6bfb9f` and suite `29088492`. The suite expected `fusefs` for the R02 CryFS mount. FreeBSD reported `fusefs.cryfs`. The worker stopped before it published the host report, so the 31 planned case results remain missing in that report. The lab verified the original mount, retired its backing image, restored the initial package state, detached the assigned test disk, and released the host lock. Suite `fb8cbc8d` accepts the assigned FUSE subtype and records an unverified mount as a case failure. Native results are still open.

Stock FreeBSD repeat `pilot-20261210T013917Z-339a70c6` used the same product and suite `fb8cbc8d`. R01 passed. R02 passed on CryFS and Cryptomator. FreeBSD shortened the gocryptfs filesystem type to `fusefs.gocryptf`. The suite published the case failure and retained the mount. The lab verified the original fixture, closed it, restored the initial package state, and released the host lock. Suite `4e72f4f2` accepts the native 15-byte type name for the assigned backend.

Stock FreeBSD pilot `pilot-20261210T022024Z-d37525c7` used the same product and suite `4e72f4f2`. B04 measured approximately 13.2 GiB free. It required approximately 13.8 GiB, including its reserve. Four cases passed. The capacity check blocked B04, and its ten dependent cases could not run. The pilot released the host lock, and offline replay reproduced all seven report files.

After the lab administrator supplied more space, stock FreeBSD pilot `pilot-20261210T024318Z-06562109` passed thirteen of fifteen cases with the same product and suite. R02 passed for all four directory engines, including gocryptfs and PEFS. The pinned Bitcoin PDF was absent. It blocked E01 and R04. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock FreeBSD repeat `pilot-20261210T032704Z-057a3731` used product `ff6bfb9f`, suite `e230ef7a`, and all four verified input files. All sixteen cases passed. R04 refused the busy close with exit code 1. It closed the same GELI vault with exit code 0 after the test process left the mount. R07 also passed on CryFS. The pilot restored the package state and released the lock. Offline replay reproduced all seven report files.

Stock FreeBSD pilot `pilot-20261210T041121Z-912110ab` used product `ff6bfb9f` and suite `2d1ca859`. R08 opened the GELI vault with the original keyfile and rejected the changed keyfile. The test still had the fixture directory open when it checked for remaining references. The check failed and the suite held the host lock. The lab verified that the original encrypted bytes stayed the same and that no mount, MD device, or session remained. It retired the fixture, restored the package state, and released the lock. Offline replay reproduced the original report. Suite `3f8d8d07` closes the test descriptor before the reference check.

Stock FreeBSD repeat `pilot-20261210T045926Z-231aabc8` used product `ff6bfb9f` and suite `86fd633d`. All eighteen cases passed. On GELI and VeraCrypt, R08 accepted the original keyfile and rejected the changed keyfile. The script verified that the original data stayed the same and that each close released the assigned resources. It restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock FreeBSD pilot `pilot-20261210T063823Z-569f1668` used product `ff6bfb9f` and suite `336ca403`. All nine cases passed. In V08, the installed CLI refused the removed read-only option and the directory create request with an inner filesystem. Each request asked for no credentials and preserved the original fixtures and native inventory. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Stock FreeBSD pilot `pilot-20261210T072830Z-b263db85` used product `ff6bfb9f` and suite `254bae41`. B04 measured about 13.3 GiB free and needed about 13.8 GiB. It stopped before the release build. Three cases passed and ten were blocked, including the four V07 directory cases. The pilot released the host lock. Offline replay reproduced all seven report files.

Stock FreeBSD repeat `pilot-20261210T075147Z-3847b4c9` used product `ff6bfb9f` and suite `8b8f0ba2`. CryFS, gocryptfs, and Cryptomator passed V07. PEFS rejected the create and preserved the same directory, sentinel bytes, owner, mode, and modification time. The suite failed the case because the sentinel change time differed. Suite `66b5755e` records that time and checks the required identity and content. The lab recovered twelve passes and one failure in revision 2. The worker restored the package state and released its lock. Offline replay reproduced all seven report files.

Stock FreeBSD pilot `pilot-20261210T083243Z-11889a87` used product `ff6bfb9f` and suite `66b5755e`. CryFS and Cryptomator passed V07. GELI refused the create and preserved the sentinel. The test treated the sentinel change time as a change to the fixture. The host held cleanup. Nine cases passed, two failed, and four were blocked. The lab verified the original file, native state, and released lease, then removed the private fixture and restored the package state. The original report stayed unchanged and reproduced all seven files offline. Suite `7f314994` applies the same protected-file comparison to BSD file refusal and lease checks.

Stock NetBSD pilot `pilot-20261210T010507Z-c89ddee2` used product `29af1edf` and suite `257cacb7`. R01 passed. In R04, the mounted payload script used the ordinary CGD fixture settings for the configured-close mount. The observer refused the request before the suite tried the close. Eight cases passed, two failed, and one was blocked. The lab verified the original CGD mount, closed and retired its fixture, restored the initial package state, and released the host lock.

Stock NetBSD repeat `pilot-20261210T015511Z-74550aef` used the same product and suite `1aaffd7b`. All eleven cases passed, including R01 and R04. The configured close returned exit code 1 while the mount was busy. It preserved the original storage and payload. After the test process left the mount, the same command returned exit code 0 without a prompt. The script released the native resources, restored the initial package state, and released the host lock. Offline replay reproduced all seven report files.

Suite `ebfaafb0` adds NetBSD R02 with CryFS on a plain FFSv2 image. A standing host check verified the native image and mount, wrote and read data as the test login, and verified release of the image and device.

Stock NetBSD pilot `pilot-20261210T072842Z-5376cd02` used product `29af1edf` and suite `254bae41`. The CryFS directory V07 case passed on FFSv2. Nine cases passed. The missing pinned Bitcoin PDF blocked E01. The lab recovered the original results in revision 2. The worker restored its package state and released the host lock. Offline replay reproduced all seven report files.

Stock NetBSD pilot `pilot-20261210T083053Z-d8c50c6f` used the same product and suite `3913ac59`. Ten cases passed, including CryFS V07. CGD V07 stopped before the create request because the test tried to read the system `sudo` file. The login could execute that file. Suite `91e39f0c` checks permission to execute the protected path. The worker restored the package state and released its lock.

Standing NetBSD pilot `pilot-20261210T023709Z-2c3b0f64` used product `29af1edf` and suite `ebfaafb0`. All twelve cases passed, including R01, R02, and R04. The R02 case verified both preferences writes and the original sentinel through three opens. The pilot restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Suite `44549121` adds the equivalent OpenBSD R02 route. The standing host check verified the FFSv2 image, wrote and read data as the test login, and verified release of the image and device. The full installed CryFS case still requires its native result.

Standing OpenBSD pilot `pilot-20261210T025208Z-f4abb72a` used product `f90f32c3` and suite `44549121`. The Rust compiler ran out of memory while it built `lurker-desktop` in B04. R02 and the other cases that require an installed package were blocked. Two cases passed, three failed, and seven were blocked. The host released its lock with clean state. Offline replay reproduced all seven report files.

Suite `7f5a7e35` adds the DragonFly R02 routes for CryFS, gocryptfs, and Cryptomator. The standing host check verified the HAMMER2 DATA filesystem and its vnode, wrote and read data as the test login, and verified release of the image and device. The installed directory-engine cases still require their native results.

Stock DragonFly pilot `pilot-20261210T021841Z-529d6907` used product `223bfa40` and suite `6965a7e8`. The fresh package build, package installation, and R01 passed. The R04 storage observation rejected the two active device-mapper names before the busy-close request. The cleanup command also rejected the ordinary DragonFly sudo prefix. The pilot recorded eight passes, two failures, and one case blocked by the retained mount. The lab verified the original mount, closed and retired the native fixture, restored the initial package state, and released the host lock. Offline replay reproduced all seven report files. Suites `cd287332` and `6811acc7` correct the two test errors.

Standing DragonFly pilot `pilot-20261210T030309Z-3723923a` used product `223bfa40` and suite `7f5a7e35`. B04 could not find the runtime license for `fusefs-libs-2.9.9_3` during the CryFS build. Four cases passed. B04 failed and nine installed cases were blocked. The host released its lock with clean state. Offline replay reproduced all seven report files.

Stock DragonFly repeat `pilot-20261210T032213Z-032576c1` used the same product and suite `e230ef7a`. The package build and install passed. CryFS opened its vault on HAMMER2. The suite set the fixture parent to mode `0711`. The native descriptor check requires read access to that directory. R02 and B06 failed. Six cases were blocked, including R04. The lab verified the original sessions, closed the CryFS vault, released the HAMMER2 image, restored the package state, and released the lock. Offline replay reproduced all seven report files. Suite `357879c9` gives the login read access to the assigned parent. The root-only journal uses mode `0700`.

Stock DragonFly repeat `pilot-20261210T042813Z-64e3eedc` used the same product and suite `14224d60`. R01, R04, R07, and the R02 cases for CryFS and Cryptomator passed. The first gocryptfs directory scan returned an empty listing after the preferences write. Suite `50be38b0` scans DragonFly FUSE directories from a fresh process. In R08, native LUKS1 rejected the changed keyfile. The test still held the source directory open during the reference check. This held the host lock and blocked the VeraCrypt case. The lab verified the original encrypted bytes, retired the detached fixture, restored the package state, and released the lock. Offline replay reproduced all seven report files. Suite `3f8d8d07` closes the descriptor before the native check.

Stock DragonFly repeat `pilot-20261210T053650Z-2a351a70` used the same product and suite `07edf5ec`. SSH timed out during the first collection. The first report kept all seventeen cases missing. A later `collect` recovered the original worker's results and preserved the first report. Sixteen cases passed, including both R08 keyfile routes. The gocryptfs R02 listing still omitted both files after the first write. The pilot restored the package state and released the host lock. Offline replay reproduced all seven files from the recovered report.

The DragonFly repeat `pilot-20261210T070517Z-4026c540` used the same product and suite `abf0bf49`. B04 measured 8.8 GiB free and required 13.8 GiB, including its reserve. It stopped before the release build and blocked its dependent cases. Four cases passed and thirteen were blocked. The pilot released the host lock. Offline replay reproduced all seven report files.

Stock DragonFly repeat `pilot-20261210T074805Z-f4ef9ccf` used product `223bfa40` and suite `b2dc944e`. Sixteen cases passed, including both R08 routes. The gocryptfs R02 directory listing gave zero entries. Reads by the two expected names returned both correct lengths and digests. The worker restored the initial package state and released the lock. The lab recovered the original results in revision 2. Offline replay reproduced all seven report files.

### Platform cases

| Platform | Work and acceptance |
| --- | --- |
| [Linux](platforms/LINUX.md) | Finish L01–L08 for keyslots, privilege, overwrite rules, ownership, namespace changes, tagged mappings, Wayland, and create policy. Reuse the existing L08 implementation. Run D01–D06 on their assigned distributions. Verify the native package and each required UFS1 or UFS2 workload. |
| [FreeBSD](platforms/FREEBSD.md) | Complete F01–F06 for GELI profiles, filesystem worker shutdown, CryFS, PEFS, busy Cryptomator close, and orderly guest shutdown. |
| [NetBSD](platforms/NETBSD.md) | Complete N01–N06 for CGD recovery parameters, identified GPT wedges, NTFS permissions, CryFS namespace and mapping behavior, and orderly ZFS restart. |
| [OpenBSD](platforms/OPENBSD.md) | Complete O01–O05 for RAID1C member identity, degraded reopen, invalid member and credential inputs, authorized CryFS operation, and read-only imports. |
| [DragonFly BSD](platforms/DRAGONFLYBSD.md) | Complete Y01–Y08 for LUKS1, VeraCrypt, HAMMER2, the pinned Go adapters, worker and monitor loss, guest restart, and FAT32 exchange. |
| [macOS](platforms/MACOS.md) | Complete the eligible M01–M06 checks for Apple images, native APFS vaults, VeraCrypt, directory operations, reopen, and identified devices. Record the optional USB sample separately. Show prohibited cases as blocked on the shared Mac. |

Stock Debian L07 pass `pilot-20261210T061436Z-5912a4c7` used product `782f51a6` and suite `780453e3`. All nine cases passed. The installed desktop drew its own Wayland window, received one Tab press and release, and closed normally through the compositor. The suite released the private session, restored the package state, and released the host lock. Offline replay reproduced all seven report files.

Stock Debian L07 repeat `pilot-20261210T064906Z-02af1c94` used the same product and suite revisions. All nine cases passed again. Each case had the same verdict and reason, and L07 recorded the same Tab press and release. The repeat restored the initial package state and released the host lock. Offline replay reproduced all seven report files.

Earlier Debian pilots `pilot-20261210T052917Z-837eb3ea` and `pilot-20261210T055027Z-9e4d059d` each passed eight cases. L07 failed in the script's input check. The first trace used queue labels that the parser did not recognize. The second showed copies of one release from two keyboard observers. Suites `67ae8fc1` and `7aff6843` handle the labels, give the started application time to bind its keyboard, and count copies of one native event by their shared serial. Both earlier runs restored the package state and reproduced the reports offline.

Stock FreeBSD F06 run `20261209T235557Z-e41d97ad` passed with product `ff6bfb9f` and suite `c50450c1`. The console command verified the normal close and measured the available shutdown time. It requested a normal reboot, verified the new boot on the same guest, and reopened the original GELI/XFS image. All five file lengths and hashes matched. The command removed its test image and released the host lock. The lab restored the original package and service state.

Standing Mac pilots `pilot-20261209T212301Z-06140648` and `pilot-20261209T214924Z-42e61da0` each passed 18 of 19 cases with product `ff6bfb9f` and suite `8b5c5922`. Apple, VeraCrypt UFS2, gocryptfs, CryFS, and Cryptomator passed the final M05 reopen. In both runs, native APFS mounted with root ownership and mode `0755`. The login user could not create the first payload directory. Both runs restored the installed package state, released the host lock, and reproduced all seven report files offline.

Pilot `pilot-20261209T231105Z-c1ef403b` repeated the Mac reopen selection with product `ff6bfb9f` and the integrated suite `ff514a4b`. It passed 18 cases. Native APFS again mounted with root ownership and mode `0755`. The first payload directory creation failed for the login user with UID 501. The pilot restored the initial package state, released the lock, and reproduced all seven report files offline.

Standing Mac platform pilots `pilot-20261209T222131Z-d499df8a` and `pilot-20261209T224419Z-28b9e0b8` used product `ff6bfb9f` and suite `a226af8b`. Each run passed VeraCrypt Btrfs and XFS, CryFS on exFAT, gocryptfs on ext4, and VeraCrypt UFS2 with the test paths in the same parent directory. Thirteen of the seventeen cases passed. The shared-Mac policy blocked four cases. The runs had the same settings, fixture lock, verdicts, and recorded assertions. Both restored the initial package state, released the host lock, and reproduced all seven report files offline. The two DMG digests differed.

### Complete qualification and verify repeatability

1. Complete the [qualification catalog](PLAN.md) before SSH dispatch. Expand the required case keys and dependencies. Check ten filesystem cells on each host. Show writable, reader-only, and out-of-scope combinations. Distinguish FAT32 exchange and optional hardware results.
2. Map existing coordinator tests to [T01–T19](CONTROL_TESTS.md). Close gaps for alternate inventory, SSH interruption, duplicate launch, late or missing results, damaged evidence, timeouts, capacity checks, cleanup, and report counts. Verify unattended execution without a model or agent.
3. Execute ordinary cases more than once on the same hardware with the same product, suite, tools, fixtures, and settings. Compare each verdict and its required observations. Timestamps and process IDs can differ. Separately verify that an offline replay of the same snapshot reproduces the report bytes.
4. Finish the [separate campaigns](CAMPAIGNS.md) for full storage and injected I/O errors, abrupt power loss, a browser profile, release signatures, OpenBSD RAID1C descriptor recovery, and macOS Cryptomator mountpoint recovery. Run destructive cases only on assigned disposable fixtures.
5. Review and commit the unfinished SQLite fixture work in small changes with its required tests. Build and install the suite from a clean revision. Record the product revision and suite revision separately.
6. Run the full eleven-host console command. Verify that independent hosts continue after a host failure. Resume collection without repeating cases. Publish machine-readable results, summary HTML, and detailed HTML. Show every failed, blocked, missing, and invalid case, its cause, and the final cleanup state. Apply the [report contract](REPORT.md).

**Completion condition.** The operator starts one console command and receives a result for every planned case. A suite that correctly reports a product defect can complete its run. A passing product qualification requires all mandatory cases and their cleanup to pass.
