# Security work for all four vault modes

Status — IN PROGRESS

Apply the [authority contract](README.md#acceptance-contract) to the
[threat assessment](../../../docs/research/vault-privilege-modes.md).
The safety objective for a targeted journalist is to limit what each
component can read, modify or retain. Do not give either mode a blanket
security rating. A source-supplied disk image and a private archive opened
on an infected laptop present different risks.

## Release decisions by route

| Route | Main exposure | Mandatory work before enabling a new path |
| --- | --- | --- |
| Privileged LUKS1 and LUKS2 | Elevated metadata parsing, hostile kernel filesystem input, active mappings and kernel key lifetime | Keep the native driver and signed vendor updates. Verify version, leases, slot and segment policy, mount confinement, key cleanup and native interoperability. |
| Unprivileged LUKS1 and LUKS2 | Private cryptsetup internals, long-lived process keys, metadata locking, raw sector access and write ordering | Disable implicit activation and token loading, isolate keys, prove geometry against dm-crypt and verify both directions under faults. Distinguish LUKS1 and LUKS2 admission. |
| Privileged VeraCrypt | Broad upstream core authority, third-party code, separate crypto and filesystem teardown | Limit privileged entry points, authenticate the caller, verify the actual engine, match both header regions and prove all auxiliary resources belong to this session. |
| Unprivileged VeraCrypt | Exposed decrypted image, userspace key lifetime, helpers and platform services capable of elevation | Enforce file-only operation at the engine, prohibit self-elevation, minimize clear-image exposure, isolate the filesystem worker and prove sync through to ciphertext. |

For any Unprivileged route with authorized filesystem work, apply the
privileged filesystem controls as well. A keyless mount service can still
read or corrupt plaintext, and a host kernel parser still handles hostile
data. Prefer a fully user-run and confined parser for untrusted images.
Never tell a user that merely choosing Unprivileged makes such images safe.

## 1. Prevent accidental and excessive authority

- [ ] Draw the actual process, identity, executable, file-descriptor and
  key flow for each admitted tuple. Include the frontend, CLI re-exec,
  privileged service, subordinate native commands, FUSE helper, crypto,
  filesystem, journal and shutdown hooks. Check real, effective and saved
  IDs, groups, capabilities, inherited descriptors and environment at
  each transition. Remove unnecessary authority before parsing input.
- [ ] Validate the final operation on the trusted side. Identify the
  caller through OS credentials and authorization, never a user-provided
  UID. Bind authorization to one action, provider, source identity, size,
  access, owner and target. Reject stale leases, replayed requests, unknown
  fields affecting authority, duplicate handles and unsolicited callbacks.
  No generic command, arbitrary options, supplied program path or shell.
- [ ] **Separate filesystem service.** Accept a live, scoped clear-view
  handle from the owning provider over an OS-authenticated local channel.
  Verify the peer and handle independently. Limit operations to the approved
  filesystem and exact mountpoint. A client descriptor alone proves neither
  provenance nor permission to format it. Restrict initialization to a fresh
  staged view with verified bounds. Never grant fresh-format authority on
  an existing vault. Use a distinct teardown grant bound to the mount.
- [ ] Treat all image bytes as hostile even if the provider is legitimate.
  A user controlling a file can change its contents despite a cooperative
  lock. Reject filesystem backends that can redirect privileged work to
  other devices, external journals, arbitrary pools, helpers or mountpoints
  unless confined to verified resources. Do not put arbitrary user-controlled
  block images behind a passwordless root mount service. Require explicit
  administrator authorization for privileged filesystem work, scoped by
  OS policy. Stop if the OS cannot enforce the boundary.
- [ ] Launch services from protected installations. Validate executable,
  loader, library, plugin, configuration and parent ownership. Clear inherited
  loader and backend overrides. Pin trusted dependencies before credentials.
  Preserve documented user-only developer overrides outside production
  trust decisions. Disallow new setuid application binaries, broad sudoers
  grants, raw disk group membership and new ambient system capabilities.
- [ ] Do not retry a cancelled, denied, timed-out or possibly executed
  request via another broker. Restrict existing pkexec/sudo transport
  selection to proven pre-execution unavailability. Unknown completion
  requires correlated discovery. Prevent double execution.
- [ ] Pin sources, keyfiles, targets and parent directories before use.
  Bind aliases by identity. Preserve allowed symlink behavior by resolving
  to a verified object once. Refuse links in private state, path replacement,
  directory traversal, mismatched device types and non-owned resources.
  Use descriptor-relative operations and OS path restrictions. Keep new
  files 0600, directories 0700, and preserve imported metadata. Verify
  effective denial from a separate UID through a traversable parent.

**Basis.** Provos, Friedl and Honeyman describe splitting an OpenSSH
monitor from less-trusted work. DARPA's Compartmentalization and Privilege
Management program sets the least-authority objective. Apply the pattern
to the filesystem service. NIST SP 800-53
AC-6 and SC-39 give review criteria for least privilege and process isolation.

- https://www.usenix.org/legacy/publications/library/proceedings/sec03/tech/provos_et_al.html
- https://www.darpa.mil/research/programs/compartmentalization-and-privilege-management
- https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- https://polkit.pages.freedesktop.org/polkit/polkit.8.html
- https://man7.org/linux/man-pages/man2/openat2.2.html

## 2. Contain parsers, workers and raw data

- [ ] Pass only pre-opened resources. Separate key holding from filesystem
  parsing. For normal mounts prefer an inherited local descriptor or an
  existing upstream private block interface over a discoverable raw image.
  Validate both directions of the channel, bound request size, lifetime
  and outstanding work, and deny unrelated network, home directory,
  other-vault and device access. Do not build a new encryption protocol.
- [ ] Audit `userspace.rs::raw_path`, auxiliary files, mount namespaces,
  control sockets, inherited handles, process inspection and mount discovery.
  A 0700 directory protects against other UIDs. Test access by an
  unrelated process of the same UID separately.
  Remove avoidable raw-path publication and metadata leakage. Where the
  user explicitly requests `open`, a usable raw view is intentional.
  Document the difference, including possible deleted-data exposure.
  Never claim same-account isolation without independent enforcement.
- [ ] Explicitly select the approved filesystem driver. Require effective
  `nosuid,nodev` or platform equivalents on data mounts. Propose `noexec`
  by default for document vaults, evaluate application compatibility before
  changing existing executable-volume behavior, and document that interpreters
  can still read scripts. Verify mount flags and matching identity after
  mount. Avoid arbitrary auto-detection by elevated tools, automatic repair,
  automount races, `allow_other`, `allow_root` and uncontrolled disk scans.
  Test any necessary native exceptions independently.
- [ ] Enforce any import restriction at the source, crypto view and
  filesystem. Linux ext4 can replay a journal even on a read-only mount.
  If recovery would require prohibited writes, refuse safely. Verify actual
  backing bytes. Never treat `noexec`, a read-only flag, `fsck` or a valid
  password as a security boundary for an untrusted parser.
- [ ] On Linux separate the narrowly scoped host FUSE mount/unmount work
  from long-lived workers. `no_new_privs` blocks setuid privilege gain and
  can break `fusermount3` if inherited too early. Arrange independent
  setup/teardown and apply irreversible restrictions before processing
  sensitive or untrusted input. Test seccomp allowlists, supported Landlock
  ABI rights and distribution MAC policy. Syscall filtering alone cannot
  confine path access. Verify denial, including Unix-domain IPC and inherited
  descriptors, without disabling SELinux or AppArmor.
- [ ] On FreeBSD evaluate Capsicum with pre-opened handles and reduced
  rights. On OpenBSD narrow `pledge` promises and lock `unveil` paths per
  role. On macOS verify the packaged engine's identity and confirm that
  any filesystem authorization leaves VeraCrypt in the login session.
  On DragonFly verify native process, descriptor, filesystem and
  resource restrictions individually. Record missing protections.
  Never equate embedded LKL's internal UID with host privilege isolation.

**Basis.** The NSA SELinux paper addresses confinement and mandatory
policy. Watson et al. demonstrate capability-based decomposition on
FreeBSD. The OS specifications below define the mechanisms that need
verification on the deployed system.

- https://www.nsa.gov/portals/75/images/resources/everyone/digital-media-center/publications/research-papers/meeting-critical-security-objectives-with-selinux-paper.pdf
- https://www.usenix.org/legacy/event/sec10/tech/full_papers/Watson.pdf
- https://man.freebsd.org/cgi/man.cgi?query=capsicum&sektion=4
- https://man.openbsd.org/pledge.2
- https://man.openbsd.org/unveil.2
- https://docs.kernel.org/userspace-api/landlock.html
- https://docs.kernel.org/userspace-api/seccomp_filter.html
- https://docs.kernel.org/userspace-api/no_new_privs.html
- https://docs.kernel.org/admin-guide/ext4.html

## 3. Minimize the lifetime of secrets

- [ ] Map all secret copies from Slint fields and CLI input through Rust
  strings, serialized helper buffers, pipes, native libraries, keyrings and
  exit paths. Avoid copies and use reviewed zeroization or secure-buffer
  APIs. Clear on success, cancellation, timeout and error. Inspect child
  inheritance and retained UI state. Never export the raw key through CLI
  output, a temporary file, an environment variable, the filesystem
  service or a process argument. Preserve password versus binary-keyfile
  semantics and special TCRYPT stdin rules.
- [ ] In key-bearing Linux workers, use non-dumpable processes, zero core
  limits, dump exclusion on secret pages and checked `mlock` for bounded
  live key allocations. Verify after exec and UID changes. Account for
  derived keys and cipher schedules in upstream code. Check lock limits
  before accepting secrets. Fail a required protection explicitly without
  silently continuing or seeking root. Do not pin whole Argon2 workspaces
  or LKL memory as a substitute. Validate equivalent platform measures and
  document any residual exposure, including UI/runtime copies.
- [ ] Disable unrequested password caches, external token plugins and
  automatic key reuse. Verify owned keyring references go away on normal
  close and recovery. Never revoke another mount's key, even for cloned
  volume UUIDs. Bound concurrent KDF jobs, metadata sizes and work requested
  by untrusted headers. Avoid reducing KDF costs under resource pressure.
- [ ] Distinguish confidentiality of a closed container from traces left
  by applications, recent-file lists, thumbnailers, backup clients, crash
  collectors, swap and hibernation. Explain protected system storage and
  independent credentials for separate investigations. Keep sensitive
  paths out of routine telemetry and test logs. Advise a trusted separate
  recovery environment after suspected compromise. Do not claim reliable
  erasure of all copies, protection against a live rootkit or coercion.

- https://man7.org/linux/man-pages/man2/mlock.2.html
- https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html
- https://man7.org/linux/man-pages/man2/madvise.2.html

## 4. Preserve data and maintain trusted dependencies

- [ ] Preserve synchronous errors through every layer. Prove filesystem
  sync and drain, worker completion, crypto barrier, host file sync and
  safe release. No success after a lost final write. Retain sticky failures,
  busy resources and unknown ownership for retry. Keep a failed staged
  vault private and distinguish uncertain publication from ordinary failure.
  Sync new metadata and parent directory entries where supported.
- [ ] Use the [release inputs](../../BUILD_AND_PACKAGING/BUILD.md#select-release-inputs)
  for private components. Document local changes to upstream code.
  Validate release signatures, hashes and build provenance. Inventory
  linked libraries, apply supported compiler hardening and test the shipped
  artifacts. Assign security update ownership for cryptsetup internals,
  libgcrypt, VeraCrypt, LKL and the FUSE runtimes. Track vendor
  backports separately. Update and retest affected components promptly.
- [ ] Keep policy and validation in safe Rust where practical. Minimize
  unsafe bindings and independently review privileged code, FFI lifetimes,
  parser boundaries, input limits and authentication. Require an explicit
  review of every crypto-adjacent patch against upstream. No local cipher,
  key mixing, KDF, format, MAC, IV or random generator design. Stop a route
  when the maintained implementation cannot supply the required semantics.
- [ ] Verify independent encrypted backups and recovery guidance. Explain
  the difference between replacing credentials and rotating a compromised
  volume key. Require independent security review before recommending new
  paths to targeted users. Keep documented limitations visible after review.

**Basis.** Pillai et al. show that persistence behavior differs across
filesystems. NSA memory-safety guidance motivates a small native boundary.
NIST SSDF informs release provenance and updates. The German BSI-commissioned
Fraunhofer SIT analysis and Quarkslab's VeraCrypt 1.18 review motivate
review of integration and maintenance. Neither assessed these Lurker builds.

- https://www.usenix.org/conference/osdi14/technical-sessions/presentation/pillai
- https://www.nsa.gov/Press-Room/News-Highlights/Article/Article/3215760/nsa-releases-guidance-on-how-to-protect-against-software-memory-safety-issues/
- https://csrc.nist.gov/pubs/sp/800/218/final
- https://www.sit.fraunhofer.de/de/presse/details/news-article/show/veracrypt-mit-leichten-maengeln/
- https://blog.quarkslab.com/security-assessment-of-veracrypt-fixes-and-evolutions-from-truecrypt.html
