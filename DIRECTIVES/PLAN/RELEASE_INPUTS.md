# Stable release inputs and native packages

Status — IN PROGRESS

**Goal** — Build the [eleven targets](../SPECS/CATALOGS/README.md#platforms) with
[stable OS dependencies and reproducible bundled sources](../SPECS/DEVELOPMENT.md#dependency-versions).

## Environment Setup

- [ ] Use target profiles for stable releases, native packages and necessary minimums.
  Accept compatible updates in Doctor, Apply and Verify.
- [ ] Drop private GnuPG/OpenSSL builds, Linux kernel replacements and the
  standalone ZFS build. Keep optional capabilities separate from required ones.
- [ ] Read direct downloads and checksums from dependency files. Check installed
  tools and preserve explicit site overrides.

## Product and Build

- [ ] Use FreeBSD's native PEFS dependency. Remove module matching and any private payload.
  Replace private DragonFly tcplay with the system API for files and partitions.
- [ ] Select bundled inputs from the product commit. Verify archives, patches
  and cached artifacts against their manifests. Reuse existing lockfiles.
- [ ] Package the [filesystem helpers](OPTIONAL_STORAGE.md#release-delivery)
  with their sources and notices. Resolve shipped helpers at runtime and keep
  platform FUSE external. Record target and runtime requirements.
- [ ] Run [Setup](../ENVIRONMENT_SETUP/TOOL.md) on all targets, then
  [Build](../BUILD_AND_PACKAGING/BUILD.md) and verify the collected packages.
  Smoke each native payload with method discovery and an age file round trip.
  Remove disposable work on each host.

**Done** — All eleven stable hosts pass setup, each verified package runs on
its target, and the recovered bytes match. Full Test Suites remain separate.
