# Stock host setup acceptance

Keep each stock image receipt and the full tool output in the lab records. The digest column identifies the start of the image digest. Use the full digest in the recorded fixture when you verify an image.

## Initial setup

| Host | Stock image digest | First Apply | Repeat Apply | Verify |
| --- | --- | --- | --- | --- |
| Debian | SHA-256 `de9d63f5e5ec5927` | `20261210T051056Z-a5a5faaa` | `20261210T052655Z-43579630` | `20261210T052712Z-c5bf5beb` |
| Ubuntu | SHA-256 `9ef2243a4319e431` | `20261207T033910Z-f7101b83` | `20261207T045153Z-a18921b4` | `20261207T045211Z-0520c351` |
| Arch Linux | SHA-256 `794eb4889b39e1f0` | `20261207T033802Z-6b82b3d6` | `20261207T045153Z-97463cb1` | `20261207T045211Z-29c88d58` |
| Fedora | SHA-256 `50bdc5e70f6a24f5` | `20261207T040701Z-dedace2e` | `20261207T044104Z-cfd6ad09` | `20261207T044119Z-3f3b8693` |
| openSUSE Leap | SHA-256 `1e326a82dc5f3118` | `20261207T041339Z-024ac50e` | `20261207T044108Z-53571f79` | `20261207T044127Z-5d07e01a` |
| Gentoo | SHA-256 `66f35977cbddbd8e` | `20261207T194044Z-bf3d1972` | `20261207T195702Z-134c1b2a` | `20261207T195836Z-1d32f9dd` |
| FreeBSD 15.1-RELEASE-p8 | SHA-256 `a5289152ea5b9145` | `20261207T032003Z-8e00aa39` | `20261207T032911Z-f1c39b93` | `20261207T032926Z-cdab5dc7` |
| NetBSD 11.1 amd64 | SHA-512 `7a65863f0d14cfcc` | `20261207T193619Z-aad48b1a` | `20261207T194445Z-25b34311` | `20261207T194733Z-997ff379` |
| OpenBSD 8.0 amd64 | SHA-256 `bc85d747c6ee4354` | `20261207T205620Z-4ef5c103` | `20261207T205736Z-e44465f3` | `20261207T205856Z-36c13094` |
| DragonFly BSD 6.5-DEVELOPMENT | SHA-256 `6a7f2d13cf1bbabe` | `20261207T210513Z-2ccab127` | `20261207T211618Z-ffdf760a` | `20261207T212247Z-adeb725b` |

FreeBSD and NetBSD started without Git and Python. Native bootstrap installed both tools. Each listed host made zero changes during Repeat Apply and Verify. The Debian, NetBSD, and OpenBSD records include the preserved tracked local edit. The Linux and DragonFly BSD records include the results of optional kernel and encryption capability checks. Review the host rows in the [completion checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md) for the native package results and open prerequisites.

### arm64 macOS first Apply

A clean arm64 guest booted macOS 27.2.1, build `26B131`, from an Apple restore image with SHA-256 prefix `233e85a09887579d`. The coordinator verified SSH key access and passwordless sudo. The test account had an active graphical login. The guest started without Xcode Command Line Tools or Homebrew.

Apply `20261211T233240Z-ecd7b4e1` verified that the SDK and compiler were absent. It requested Command Line Tools installation with `xcode-select --install` and kept the operation ready to resume. Apple Software Update installed Command Line Tools 27.2 on the guest. The native checks found the SDK and compiler. Resume reported a boot identity mismatch. The OS returned a different microsecond field for the same boot time after first-boot setup. Keep the original operation evidence. The standing arm64 Mac has separate passing DMG package-cycle evidence.

Tool revision `0ef6d6c6` used the kernel boot session UUID. The native administrator guard verified the UUID against the active setup lock. Apply `20261211T234630Z-d3539ef8` installed Homebrew and the native build packages. It created the development checkout and prepared the private DMG and report tools. Repeat Apply `20261211T235154Z-a6798852` and Verify `20261211T235241Z-94ca1994` made zero changes and preserved a local branch and tracked edit. All three records report the same boot UUID. They list the missing macFUSE and FUSE-T runtimes as blocks. The graphical login was ready. The selected Python still needs Accessibility approval for desktop input.

The lab installed the signed macFUSE 5.5.0 and FUSE-T 1.2.9 packages on the clean guest. Apply `20261211T235658Z-599257df` and Verify `20261211T235745Z-8b12c2e9` reported ready and made zero changes. The branch and edit still matched the initial observations. The FUSE checks verified the installed files. Separate native cases must verify that each required filesystem extension can mount and release a fixture.

After a guest reboot, tool revision `03a2618a` ran Apply `20261212T000438Z-d74a7267` and Verify `20261212T000525Z-f47223ab`. Both reported ready, made zero changes, and retained the modified development checkout. Both found the graphical login. Neither Accessibility nor Screen Recording was approved for the selected suite Python. The desktop cases still require the applicable approval.

Stock Verify `20261212T044901Z-eaac8578` and Apply `20261212T045020Z-9b1b0301` reported ready and made zero changes. The [Mac startup text probe](../TEST_SUITES/DESKTOP_WINDOW.md#native-macos-startup-text-acceptance) compiled with the stock Command Line Tools. The graphical session was available. Both approvals still showed as missing.

## Preserve an edited development checkout

The following stock guest controls used a separate editable checkout or compared the existing checkout before and after the operation. Repeat Apply and Verify made zero changes. The receipts retained the dirty flag, the checkout commit, and the tree. The separate Git observations verified that the local branch and tracked edit stayed in place. Use the first Apply records above for bootstrap evidence.

| Host | Repeat Apply | Verify |
| --- | --- | --- |
| Debian | `20261212T002808Z-64d7294e` | `20261212T002838Z-095bbe31` |
| Arch Linux | `20261211T182622Z-07228d2d` | `20261211T182710Z-2f26227b` |
| Ubuntu | `20261211T183502Z-0b29d1fa` | `20261211T183519Z-00ffe266` |
| Fedora | `20261211T182635Z-266dff20` | `20261211T182650Z-1781694e` |
| openSUSE Leap | `20261211T182638Z-21c58143` | `20261211T182655Z-ebd0579f` |
| Gentoo | `20261211T182945Z-957989f5` | `20261211T183022Z-26a3d709` |
| FreeBSD | `20261211T184804Z-6a62f683` | `20261211T184832Z-58e9b08c` |
| NetBSD | `20261212T002502Z-7bd73c5e` | `20261212T002537Z-b9053440` |
| OpenBSD | `20261212T002505Z-e08f3823` | `20261212T002543Z-28b5b56e` |
| DragonFly BSD | `20261212T002502Z-2a331c59` | `20261212T002537Z-b3cfb4c6` |
| arm64 macOS | `20261211T235154Z-a6798852` | `20261211T235241Z-94ca1994` |

The Debian, NetBSD, OpenBSD, and DragonFly BSD controls used suite `619c9469`. Each initial Apply created an independent editable checkout. NetBSD and OpenBSD reported ready. DragonFly BSD reported blocked for CMS ML-KEM-768 and ML-KEM-1024. Debian reported blocks for the matching kernel headers, four filesystem modules, and three encryption capabilities. Each control compared the branch, commit, tree, Git status, and edited file digest after Apply and again after Verify. All observations matched.

## Repeat after qualification

The tool at revision `043c2199` used the existing stock guests. Repeat Apply and Verify made zero changes on all five hosts. The receipts kept the same checkout commit, tree, dirty flag, and dependency lock for all three operations.

| Host | Stock image digest | Apply | Repeat Apply | Verify |
| --- | --- | --- | --- | --- |
| Arch Linux | SHA-256 `794eb4889b39e1f0` | `20261210T161248Z-9d633019` | `20261210T161308Z-a4cc3876` | `20261210T161327Z-ca4c8d0d` |
| Ubuntu | SHA-256 `9ef2243a4319e431` | `20261210T161248Z-04464337` | `20261210T162649Z-ab11518d` | `20261210T162705Z-955b54cb` |
| NetBSD 11.1 | SHA-512 `7a65863f0d14cfcc` | `20261210T161248Z-e5a2e596` | `20261210T161308Z-8f152dd1` | `20261210T161326Z-0ab21f78` |
| OpenBSD 8.0 | SHA-256 `bc85d747c6ee4354` | `20261210T161248Z-3c9b8ea6` | `20261210T161317Z-3c84c43c` | `20261210T161335Z-11510c58` |
| FreeBSD 15.1-RELEASE-p8 | SHA-256 `a5289152ea5b9145` | `20261210T161248Z-e86ec775` | `20261210T161316Z-1b60c814` | `20261210T161334Z-0c4f93da` |

Arch Linux reported three unavailable capabilities. They were the HAMMER2 and ZFS kernel modules and GnuPG post-quantum support. Its installed package passed the 17-case [Arch Linux pilot](../TEST_SUITES/COMPLETION_CHECKLIST.md) with product `37e41152` in round `pilot-20261210T140039Z-1f26a517`.

Ubuntu Apply installed one rebuilt Linux filesystem helper. Repeat Apply and Verify used the same dependency lock and reported the same two unavailable capabilities, the HAMMER2 kernel module and GnuPG post-quantum support. The stock Ubuntu package passed with product `1eed894b` in round `pilot-20261210T131523Z-9e2bfce4`.

NetBSD and FreeBSD reported ready. NetBSD passed the package cycle with product `29af1edf` in round `pilot-20261210T094303Z-9b12be25`. FreeBSD passed the package cycle with product `ff6bfb9f` in round `pilot-20261210T145126Z-8385d079`. The FreeBSD repeat also verified the setup after the V10 reboot.

OpenBSD reported ready. The earlier native packaging check rejected a VeraCrypt runtime dependency. A later stock console run passed the native build, package installation, and restoration. See the [OpenBSD results in the completion checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md#build-install-and-restore).

## Setup and package handoff

Each native pilot below records the SHA-256 digest of its Apply receipt. The archived native recheck verified the host and boot, profile, package versions, selected tools, and capabilities. The recorded product commit and tree match the detached build input. The editable checkout can stay on the developer's branch. Apply records the changes it made. Use the receipt and the pilot to inspect the complete observations.

| Host | Apply operation | Apply digest prefix | Native pilot | Build, install, and restore |
| --- | --- | --- | --- | --- |
| Debian | `20261210T190651Z-adc45318` | `3a3da86d319f` | `pilot-20261210T190709Z-153e4f28` | Pass |
| Ubuntu | `20261209T183658Z-54f33daa` | `772573ff66d3` | `pilot-20261209T183756Z-0b84b582` | Pass |
| Arch Linux | `20261209T192319Z-a22bd14d` | `a79e36b5c57f` | `pilot-20261209T192516Z-de50906d` | Pass |
| Fedora | `20261209T190505Z-119b0d32` | `996155929519` | `pilot-20261209T190538Z-729b0666` | Pass |
| openSUSE Leap | `20261209T183825Z-f492f103` | `60e46cf550d4` | `pilot-20261209T183951Z-edd1ec28` | Pass |
| Gentoo | `20261209T194837Z-f1ca43a1` | `595c56e4be84` | `pilot-20261209T194948Z-fec820e6` | Pass |
| FreeBSD | `20261209T200302Z-f9b882c4` | `29094181077d` | `pilot-20261209T200317Z-a789c455` | Pass |
| NetBSD | `20261210T094246Z-6eb82d0d` | `57123c1c224c` | `pilot-20261210T094303Z-9b12be25` | Pass |
| OpenBSD | `20261211T224002Z-7cdb5f48` | `9ad089fc20055` | `pilot-20261211T224021Z-a99c8e89` | Pass |
| DragonFly BSD | `20261209T183821Z-c09a5680` | `64657371ee4b` | `pilot-20261209T183914Z-2d681928` | Pass |
| arm64 macOS | `20261209T173344Z-87825401` | `abfbe6ba0814` | `pilot-20261209T173440Z-bdbb9edc` | Pass on the standing Mac |

The OpenBSD package handoff passed B04, B05, and B06. The [suite results](../TEST_SUITES/COMPLETION_CHECKLIST.md#build-install-and-restore) record the earlier packaging failure and the separate source-test failures in the later round.

## Restore a missing package after an SSH reply is lost

Stock Debian Apply `20261210T051056Z-a5a5faaa` used the setup tool from a virtual environment outside the product checkout. It received the private local commit `2950c8e7` in a Git bundle and verified the commit and its tree. The lab interrupted SSH after the native package log recorded the `bc` installation and while the worker was still active. Resume collected the same operation. Repeat Apply made zero changes, and the tracked local edit stayed in place.

On the stock Debian guest, the lab removed `dosfstools` and ran Verify with tool revision `784e9337`. Verify `20261213T055526Z-a866a7ea` exited 2 and identified `dosfstools` as the only missing package.

Apply `20261213T055540Z-1abeb439` installed `dosfstools` version `4.2-1.2`. The lab control dropped the terminal SSH reply after the native worker finished. Resume collected the original receipt with the same digest. The native package log showed one installation. The package inventory, manual package selections, and FAT tool digests matched their initial values. The host lock was clear. The receipt still reported missing HAMMER2 support and an existing `.envrc` that needs operator review.

## Retain the host lock during a BSD reboot

Native reboot handoff controls passed on stock NetBSD (`native-handoff-d9601f26de22`), OpenBSD (`native-handoff-44c0a4052a1e`), and DragonFly BSD (`native-handoff-7d95995be835`). Each guest booted the same kernel and kept the original host lock. The administrator handoff recorded the old and new boot identities. A second confirmation returned the same handoff. The control then released the lock.

The first NetBSD and DragonFly BSD checks stopped because the ordinary SSH login could not execute `shutdown`. The root account could execute it through the existing passwordless sudo access. Tool revision `c5e2b683` uses that access for the preflight check. The succeeding controls used the existing group assignments.

On stock NetBSD, the [N06 shutdown hook](native/netbsd/README.md#zfs-shutdown-hook-for-n06) passed its install and verify checks and exported the assigned pool during the native reboot. On the new boot, Apply `20261212T052924Z-705a3e73` restored the standard X11 socket directory. Verify `20261212T053020Z-c2dad402` reported ready and made zero changes.

Stock DragonFly Apply `20261212T034726Z-55ef9089` created an editable checkout under a separate source root and verified development activation. It prepared the stock device mapper for the confirmed boot. The two CMS ML-KEM capabilities stayed blocked. The [LUKS1 reboot procedure](../TEST_SUITES/ROUND.md#dragonfly-bsd-luks1-reboot-in-a-round) uses the same native module load after a normal reboot.

Stock DragonFly Apply `20261212T054535Z-6742a0cc` made a separate development checkout for the [VeraCrypt reboot control](../TEST_SUITES/ROUND.md#bsd-veracrypt-file-reboot). It verified development activation. The original checkout's `.envrc` kept its digest. After the interruption control, Apply `20261212T055111Z-b87cfcf2` and Verify `20261212T055145Z-c5d8ffc3` made zero changes and verified activation on the new boot. The two CMS ML-KEM capabilities stayed blocked.

Stock OpenBSD Apply `20261212T042523Z-fc5424da` recorded the new boot after the native FFSv2 control. Setup reported ready and made zero changes. It kept the modified development checkout at commit `829a66f6`.

Stock OpenBSD Apply `20261212T043734Z-223034c3` recorded the new boot after the library relinking control. The receipt reported ready, zero changes, and the same modified development checkout. See the [OpenBSD runtime check](../TEST_SUITES/COMPLETION_CHECKLIST.md#build-install-and-restore).

## Capacity

Stock Debian Apply `20261210T163639Z-b980a374` used tool revision `dfba5a32`. The lab operator assigned a temporary source filesystem with 134,217,728 available bytes. Setup required 2,147,483,648 bytes on that filesystem. It reported the source path, both byte counts, the host and boot identities, and the requested product revision. It exited 2 before it cloned or changed packages. The package inventory hash stayed the same, and the host lock was released. The lab operator removed the temporary filesystem.

Standing Gentoo B04 also stopped before it used a working filesystem with less than the required space. A later run used an operator-provided scratch disk and passed D06. See the [Gentoo results in the completion checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md).
