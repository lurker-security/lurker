# Test script contract

Supply one coordinator, one host worker and a versioned recipe catalog with the future test suite.
Use the same worker interface on all six OS families.
Select the OS adapter by native identity and the Linux setup recipe by distribution ID.
Use SSH only for transport. All test actions and assertions execute on the selected host.

## Recipe records

| Record | Required fields and behavior |
| --- | --- |
| Target setup | Host ID, accepted release, architecture, kernel cohort, repository snapshot, package names and versions, tool locations, checksums and probes. Associate each capability with its dependent cases. |
| Input | Named file, origin, exact bytes or generation procedure, length and SHA-256. For private credentials, specify generation and transport only. |
| Build | Case ID, native target, ordered argv lists, login identity, working directory, allowlisted environment, dependency lock and output manifest. |
| Test | Catalog ID, dimensions, expected source and artifact, fixture setup, ordered assertions, deadlines, dependencies and cleanup inventory. |
| Assertion | Stable step ID, operation, identity, inputs, expected exit or signal, comparison rule, expected value and evidence destination. |
| Recovery | Triggering case, required resource identities, ordinary release steps and final probes. An uncertain identity retains the resource. |

Use typed parameters for paths, integers, host IDs, digests and case keys.
Pass parameters as individual argv elements. Never interpret a site value as shell code.
Read secrets from private descriptors or the tested terminal. Never retain input transcripts.
Support exact equality, byte equality, digest equality, set equality, integer range and required absence.
Freeze the expected diagnostic class for each rejected request. Exit status alone cannot prove correct refusal.
Use the suite revision to supply all comparison rules. Case results cannot select new commands or change expected values.

## Native setup and package dispatch

| Target | Bootstrap and native install | Required profile checks |
| --- | --- | --- |
| archlinux | pacman, then pacman package install | Matching kernel headers, write-enabled UFS, FUSE2/FUSE3 and Fontconfig fonts |
| debian, ubuntu | APT, then local DEB install | dpkg-deb, matching kernel modules, corrected UFS2 driver and X11/Wayland dependencies |
| fedora | DNF, then local RPM install | rpmbuild, matching kernel-devel, filesystem drivers and user FUSE |
| opensuse | Zypper, then local RPM install | Leap package identity, rpmbuild, UFS module configuration and native UFS2 driver |
| gentoo | Portage, then merge the local repository package | Verified distfile, package keywords, USE flags and running kernel configuration |
| freebsd | pkg, then native package add | GEOM, GELI, PEFS module, FUSE, marker5 guardian and correct 512-byte provider support |
| netbsd | pkgin or pkg_add, then native package add | CGD, WAPBL, ReFUSE/puffs permissions and the corrected native libraries |
| openbsd | pkg_add | bioctl, vnconfig, two independent mirror members, native readers and trusted CryFS |
| dragonflybsd | pkg, then native package add | Native cryptsetup, dmsetup, HAMMER2, stock FUSE, Go adapters and private tcplay |
| macos | Xcode command line tools and Homebrew, then app copy from DMG | Native arm64 tools, external macFUSE, FUSE-T FSKit, guardian and graphical login session |

Use the existing Unix, BSD and DMG builders with exact source and staging hashes.
For the Mac DMG, select `--folder-backends gocryptfs cryfs cryptomator`.
For Linux, run the two private VeraCrypt transport components against the separate host filesystem driver.
For DragonFly and OpenBSD, use the supported system Rust toolchain. Honor site tool paths on every target.
Test each optional tool's actual operation. A matching executable name or version string alone is insufficient.

## Invocation and evidence

The worker accepts a verified plan, host ID and round directory. Refuse a mismatched plan or repeated launch token.
Run each operation with its declared identity. Resolve elevated executables from administrator-controlled locations.
Wrap existing harnesses only after checking their inputs, options, assertions, privilege and cleanup.
Replace historical usernames, absolute lab paths, debug binary defaults and cached run IDs with frozen typed inputs.
A harness-wide exit zero is insufficient when it skipped a required case. Import its individual observations.
Use a fixed reason code for every terminal action. A failed probe must name the affected capability.

The coordinator accepts a committed revision from any clean clone. It must work without the project lab inventory.
A site can use pinned package mirrors or a verified dependency cache.
A complete release of the future suite includes the setup locks, test recipes, fixtures and report template.
Reject an incomplete catalog before launch. No stage can call an LLM, invoke an AI agent or wait for a prose decision.
