# Verification and release gates for vault privilege selection

Status — IN PROGRESS

Use the [mode contract](README.md), [platform decisions](PLATFORMS.md) and
[security requirements](SECURITY.md). Require positive evidence for every
advertised route. A source review, a successful header check and a FUSE
mount each answer a different question. None proves a writable lifecycle.

## 1. Build and eligibility

- [ ] Extend the [build checks](../../BUILD_AND_PACKAGING/CHECKS.md) and
  `tools/build/checks/test-linux-userspace.sh`. Verify the installed
  manifests, trusted paths, provider protocols, linked libraries, reviewed
  patches and known-answer tests. Exercise packaged and missing components
  independently. Never ship a test-only authority override.
- [ ] Run core and client tests from `lurker/`. Generate a table from
  compiled policy for each action, method, mode, credential class and
  filesystem. Compare its decisions against independently specified
  expected results including disabled states. Do not use the product's
  discovery output to decide which product cases to skip.
- [ ] Record a separate result for each [reference host](../../TEST_SUITES/SCOPE.md#upstream-test-machines).
  The current Linux Btrfs baseline covers privileged LUKS1, privileged
  LUKS2 and both VeraCrypt paths. That gives 6 distributions × 4 paths
  × 3 ciphers × 2 credential classes = **144** creation combinations
  (24 per host). Add the same cipher and credential coverage for each
  newly implemented mode before enabling it. Use real create profiles.
  Expand to every claimed
  [stable filesystem](../../SPECS/CATALOGS/FILESYSTEMS.md) by operation.
  Keep missing host support visible. Never infer a pass from a sibling row.
- [ ] Generate mode cases only for [implemented vaults](PLATFORMS.md#current-implementations).
  Exercise VeraCrypt independently on macOS, FreeBSD, OpenBSD and
  DragonFly BSD. Include DragonFly LUKS1. For each unavailable mode,
  require refusal before secret input, authorization, file creation,
  attachment or mutation. Verify that both clients agree.
- [ ] On the assigned Apple silicon Mac, verify omitted mode and explicit
  Unprivileged use the same VeraCrypt file workflow through close. Check
  that discovery and the desktop keep Privileged unavailable. Reject the
  explicit privileged request in both CLI and helper before any prompt
  or state change, even with cached filesystem authorization.

## 2. Prove who does the work

Start the product as an ordinary login user. Observe effective authority
separately with native test facilities. A privileged observer must never
lend privileges, descriptors or credentials to the product. Record process
and service identity, capabilities, helper boundaries and the resource
opened at each phase. Never collect secret buffers or raw mapper tables.

| Test condition | Required observation |
| --- | --- |
| Unprivileged and user-capable filesystem | No request for administrator authorization. Verify bounded OS user-mount helpers independently. No elevated credentials, crypto, encrypted-source attachment or plaintext publication outside the approved view. |
| Only formatting needs authority | Authorize one fresh filesystem initialization. Repeat open, mount, unmount and close with admin authorization unavailable. |
| Only mount or unmount needs authority | Request just the necessary step on the identified clear view. No authorization on raw open or crypto close. Recheck after login and after any cached grants expire. |
| Formatting and mounting both need authority | Disclose and verify each grant and teardown independently. No reuse to initialize an existing disk. |
| Privileged selected with a user alternative | Use the approved native route. Confirm the privileged operation and release. Remove the alternative and repeat. No requirement to run any filesystem stage as a user. |
| Authorization cancelled, policy changed, backend failed or helper too old | Fail the chosen operation. No downgrade, privilege retry, partial publication or duplicate request. Preserve live resources safely on a failed close. |

- [ ] Exercise every row in component tests and each applicable native
  case. Reject a forged filesystem request, substituted object, wrong
  session, wrong caller, replay and stale mount identity. Verify that
  authorization for formatting never permits a generic write or unlock.
- [ ] In both clients, mount an Unprivileged vault whose filesystem is
  unknown until unlock. Verify one unlock and no administrator prompt
  for a user mount. For a mount requiring authorization, verify the OS
  prompt follows detection and approval continues the same session.
  Check that cancellation leaves no new mount, no credential replay
  and no privileged crypto process. Preserve any pre-existing session.
- [ ] Test ordinary user, unrelated UID and same-UID processes separately.
  Verify actual root-directory permissions and mount flags. Check exposure
  of raw paths, child descriptors, keyrings, core files, crash logs and
  desktop history with disposable secrets. Report pass/fail without
  disclosing credentials, their hashes or user paths.

## 3. Prove interchange and recovery

- [ ] Require independent stock-engine sector checks from the
  [Linux provider plan](PLATFORMS.md#login-user-luks-implementation) first.
  For VeraCrypt verify interoperability with upstream for each common
  profile. Use the same closed file across implementations, with only
  one writer at a time. Check backup headers as well as the primary.
- [ ] Extend [V01–V10](../../TEST_SUITES/STORAGE.md) and
  [L01–L08](../../TEST_SUITES/platforms/LINUX.md#linux-regressions).
  Adapt `tools/qa/cases/test-linux-cross-mode.py` to exercise explicit
  selection from the same login account for all three formats. Keep the
  cross-UID controls. Exercise both creation directions. Write four
  payloads, verify namespace changes, close, reopen in the other supported
  mode, append, close and verify all five digests in the original mode.
  Repeat in one mode alone. Compare native identities and final inventory.
- [ ] Extend `test-linux-loop-lease.py`, `test-credentials.py` and
  `linux_userspace_veracrypt.py`. Cover aliases, simultaneous acquisition,
  cloned UUIDs, wrong credentials, invalid metadata, binary keyfiles,
  unsupported features, keyslot edits during use, busy close, protected
  destinations, force, automatic reader restrictions and tag conflicts.
  Check refusal leaves the other session usable and protected bytes intact.
- [ ] Run [fault campaigns](../../TEST_SUITES/CAMPAIGNS.md) separately.
  Inject cancellation, worker loss, out-of-space, short write, failed
  flush, lost acknowledgment and interruption around publication and
  teardown. Require truthful errors, recoverable state and preserved
  acknowledged data. Verify no unrelated resource was released. Use only
  disposable authorized guests for reboot. Never reboot the physical Mac.
- [ ] Simulate shutdown and reboot during a write, a busy close and a
  pending filesystem authorization. Include expired authority and failed
  flushes. Verify no Lurker component requests a delay, vetoes shutdown
  or reboot, prompts, waits for user input or requires cleanup to succeed.
  Never report an interrupted close as successful.

## 4. Verify the shipping clients and release

- [ ] Extend [S01–S07](../../TEST_SUITES/FRONTENDS.md), helper JSON tests
  and native desktop input. Compare CLI help, discovery, refusal codes,
  enabled states, visible authorization details and the observed route.
  Exercise both syntaxes, omitted defaults, duplicate and invalid options,
  old `--unprivileged`, ineligible methods and device selection. Preserve
  existing device policy and separate its tests from file fixtures.
- [ ] Exercise every supported choice in the installed Slint app, including
  keyboard activation, stale results, refresh after dependency changes,
  greyed choices, authorization cancellation and close after restart.
  Verify actual storage changes and helper identity. Create in the desktop
  and reopen via CLI, then reverse. Check mismatched close assertions,
  legacy session discovery and client/helper version skew.
- [ ] Keep [setup](../../ENVIRONMENT_SETUP/README.md),
  [build](../../BUILD_AND_PACKAGING/README.md) and
  [package QA](../../TEST_SUITES/ACCEPTANCE.md) independent. Use one
  operator per assigned host for development. Run installed package QA
  from a verified Build ID with scripted selection, evidence, restoration
  and replay. No product builds during QA. Require the all-host round
  and applicable separate campaigns. Keep logs outside Git.
- [ ] Include requested and effective mode, filesystem authority per step,
  OS, build, provider, profile, observed lifecycle and cleanup in each
  result. Distinguish an expected refusal from a failed or blocked test.
  Withhold any unverified route. Require security review, restoration,
  updated catalog and client documentation before advertising support.
