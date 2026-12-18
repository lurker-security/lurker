# Selectable privilege for LUKS and VeraCrypt file vaults

Status — IN PROGRESS

Limit privilege selection to [implemented file vaults](PLATFORMS.md#current-implementations).
Cover LUKS1, LUKS2 and VeraCrypt on all six Linux distributions, VeraCrypt
on macOS, FreeBSD and OpenBSD, and LUKS1 and VeraCrypt on DragonFly BSD.
Exclude new OS ports and physical devices.

Qualify **Privileged** and **Unprivileged** independently for each
existing backend. Enable only verified modes. Treat the two LUKS versions
as independent compatibility targets within each mode.
Use [the evidence and limitations](../../../docs/research/vault-privilege-modes.md)
and the [backend registry plan](../BACKEND_REGISTRY.md).

- [Current implementations and work per platform](PLATFORMS.md)

- [Hardening tasks, threat boundaries and supporting research](SECURITY.md)

- [Native verification matrix and release gates](QUALIFICATION.md)

## Acceptance contract

Mode is a choice for one operation on a **regular file**. It never changes
the encrypted format. After a clean close, a user can select either supported
mode on the same file without conversion. Never switch the authority of a
live session.

| Operation | Unprivileged | Privileged |
| --- | --- | --- |
| Allocate, protect, initialize and publish the vault | Login user, including any new staging file and forced replacement | Existing authorized workflow permitted |
| Create encrypted header, keys and slots, fill encrypted storage | Login user only, including `cryptsetup luksFormat` | Native or private authorized workflow permitted |
| Authenticate, open, serve sectors, flush ciphertext, close and release keys | Login user throughout | Native authorized workflow permitted |
| Format or initialize the inner filesystem | Prefer login user. Permit a separately authorized filesystem operation only when needed. | Native authorized workflow permitted |
| Mount, flush and unmount the inner filesystem | Prefer login user for each operation. Permit the same bounded filesystem exception when needed, including daily use. | Native authorized workflow permitted |

- [ ] **Keep the exception specific.** A filesystem tool may operate only on
  an already-decrypted, identified view for the requested filesystem. It
  cannot receive passwords, keyfiles, volume keys, a writable header, the
  backing ciphertext file, or authority to open/close crypto. A privileged
  loop, vnode or mapping of the encrypted source, elevated VeraCrypt core,
  root tcplay or brokered dm-crypt unlock disqualifies Unprivileged.
  A temporary attachment of an already-decrypted view qualifies only when
  indispensable to a verified filesystem operation and torn down with it.
  Never attach for an open-only request under this exception.
- [ ] Resolve filesystem authority **per step** before launching it. Choose
  the qualified user path when available. A missing dependency or genuine OS
  limitation can justify a predeclared authorized alternative. An I/O error,
  credential failure, failed user mount, busy close, failed policy check
  or cancelled prompt cannot trigger an elevated retry. A formatting-only
  exception gives no permission for subsequent mount or close.
- [ ] Describe any necessary authorization in advance, including whether it
  recurs on unmount. Normal host facilities for user mounts (e.g.
  `fusermount3` or macOS disk-image services) remain dependencies. Distinguish
  them from an operation requesting administrator authority. Count `sudo -n`,
  cached grants and authorized daemons by what they do, regardless of prompts.
  No promise that an Unprivileged vault always runs without a filesystem prompt.
- [ ] Privileged permits the normal native authorized stack. Do not require
  a working login-user implementation, downgrade a request, or manufacture
  a root operation to fill an unsupported cell. Retain least privilege
  within that stack. Never elevate the desktop itself.

## 1. Make one decision in the core

- [ ] Extend `lurker-core/src/model.rs`, `api.rs`, `actions/route.rs` and
  `filesystem_choices.rs`. Reuse `PrivilegeMode`. Preserve **omitted** vs
  **explicit** selection until resolution. The legacy serde default
  `Privileged` alone cannot establish intent or actual authority.
- [ ] Return a typed result per OS, installed build, operation, source kind,
  method/version, requested mode, caller identity, filesystem when known,
  cipher and credential class. Include selected crypto engine, authority,
  filesystem provider, each required authorization, supported access,
  dependencies and a stable reason code plus a short user-facing reason.
  Keep support policy compiled into the product. Never parse Markdown.
- [ ] Combine stable eligibility, packaged adapter and protocol versions,
  host policy and tool/driver readiness. Test just the dependencies needed
  by this operation. Missing formatters cannot disable ordinary open.
  Distinguish unsupported, unimplemented, unqualified, missing prerequisite,
  incompatible helper, policy denial, authorization required, ready and
  pending inner-filesystem detection. A viable authorized route is selectable.
- [ ] Keep menu probes read-only, bounded, off the UI thread and free of
  passwords, elevation, speculative mount operations and device enumeration.
  Recheck the choice on dispatch with the pinned source. Verify actual
  permissions during execution. A stale success must never override failure.
- [ ] When mounting an existing vault with an unknown filesystem, validate
  the crypto mode and unlock once. Identify the filesystem inside that
  session and check its mount **and unmount** requirements. Use the
  login-user path whenever available in Unprivileged mode.
- [ ] In Unprivileged mode, if an interactive filesystem step needs
  administrator access, explain which step and why. Let the OS request
  authorization at that point (for example, via `sudo` in the terminal).
  Lurker never collects the administrator password. Keep the same
  unprivileged crypto session and never request the vault password again
  for that operation. Disclose any separate unmount requirement up front.
  If the filesystem is unsupported or mount authorization is denied,
  cancelled or unavailable, close only the new view opened for this mount.
  Preserve recoverable state if cleanup fails. Never retry with privileged
  crypto.
- [ ] Keep default routing compatible when omitted. Preserve Linux LUKS
  privileged by default, the existing eligible VeraCrypt login-user preference
  on Linux, macOS native file routing and BSD native defaults. Resolve once
  before dispatch. Where no prior route exists use the qualified login-user
  route first. An explicit unavailable selection is an error. An explicit
  Unprivileged request from root must fail before any secret or backend probe.
  Preserve the existing automatic writer/reader rules within the selected
  route. Do not add an access-mode switch.

## 2. CLI and desktop

- [ ] Add one value-taking option `--mode privileged|unprivileged` to the
  shared action catalog and parser. Accept both option syntaxes and exactly
  one value. Reject duplicates, unknown values, `auto`, and the removed
  `--unprivileged` flag. Retain canonical methods `luks1`, `luks2` and
  `veracrypt`. Update CLI general and per-action help.

```text
lurker create --method luks2 --mode unprivileged --size 4GiB vault.luks
lurker open --method luks1 --mode privileged archive.luks
lurker close archive.luks
lurker mount --method veracrypt --mode unprivileged vault.hc /home/alex/vault
lurker unmount /home/alex/vault
```

- [ ] Apply to `create`, `open`, `mount` and vault forms of `encrypt` and
  `decrypt`. Use the resolved method, including Linux default creation and
  positively identified LUKS headers. Keep the requirement to name
  VeraCrypt for unidentified Linux files. Reject a conflicting version and
  never reinterpret a damaged LUKS header as VeraCrypt automatically.
- [ ] For `close`, `unmount` and supported `sessionClose`, omit the selector
  in the UI and use the owner. Accept a supplied CLI mode only as a matching
  assertion. Reject mismatches before touching storage. Validate `--tag`
  only for compatible native LUKS mappings. Keep a wrong or ambiguous
  target from becoming a request to close an unrelated mapping.
- [ ] Reject explicit mode for devices (including aliases), directories,
  individual-file crypto, other vault methods and maintenance. Leave
  keyslots, repair, re-encryption, suspend/resume and migration under their
  existing independent authorizations. Guard them against live sessions
  in either mode. Keep migrations' source and destination decisions separate.
- [ ] Extend `methodList --json` additively with each mode's per-action
  capabilities. Show the effective mode, backend and any filesystem
  authorization in human and JSON session results. Give CLI errors the
  same reasons as disabled controls. No secrets in discovery output.
- [ ] For [macOS VeraCrypt file vaults](PLATFORMS.md#macos), keep
  Unprivileged as the only mode. Omission and `--mode unprivileged`
  use the same upstream login-session workflow. Grey out Privileged
  and reject `--mode privileged` before requesting credentials. Explain
  that macOS runs VeraCrypt file vaults as the login user. Any necessary
  filesystem authorization leaves the vault mode unchanged.
- [ ] In `lurker-desktop/src/logic.rs`, `main.rs` and `ui/app-window.slint`
  add two adjacent native Slint choices next to the vault method. Show
  them only for eligible file actions and a selected or identified LUKS or
  VeraCrypt method. Keep an unavailable mode visible, grey and inaccessible
  to activation, with an accessible reason. Hide the control on device
  selection. Show the owning mode on active sessions.
- [ ] Keep filesystem and mode choices consistent in both directions.
  If a selection becomes unavailable, retain it disabled and block submit
  until corrected. Never silently replace an explicit selection or filesystem.
  Before submission show e.g. “Unprivileged · Formatting requires administrator
  approval” or “Unprivileged · Mount and unmount require administrator
  approval”. Do not call a route passwordless solely because authorization
  is cached. For unknown files show pending detection, then the actual plan.
- [ ] Refresh after action, method, file/device, filesystem, cipher or
  credential changes, after installation refresh and when returning to a
  form. Discard stale async replies. Preserve an applicable explicit choice
  through redraws. Clear hidden field values when scope changes. Cover
  keyboard navigation, screen-reader labels, zoom and both themes.

## 3. Preserve intent across authorization and close

- [ ] Add a negotiated capability for the new route and its per-operation
  authority decisions. Keep protocol 3 and existing gates for legacy
  requests. Before transmitting vault secrets, require agreement on mode,
  method/version, operation and any known filesystem requirements. For
  an unknown filesystem, negotiate support for detection after unlock.
  This grants no filesystem privilege. Keep the user session alive while
  the client obtains any required authorization for the identified step.
  Legacy VeraCrypt readiness and a defaulted JSON field are insufficient.
  Reject old helpers that might ignore the new contract. No silent resend.
- [ ] Update `lurker-desktop/src/helper.rs`, `lurker-helper/src/main.rs`,
  `lurker-cli/src/cli.rs` and `lurker-core/src/lib.rs` together. Revalidate
  inside each boundary, including direct JSON, root re-entry and BSD CLI
  re-exec. Never forward a secret-bearing Unprivileged command for privileged
  execution. Use a distinct, restricted credential-free filesystem request.
  Preserve the desktop's private helper boundary and the CLI's direct core use.
- [ ] Make `userspace.rs` sessions backend-aware. Replace the hardcoded
  VeraCrypt raw path with typed provider identity. Record actual method,
  mode, operation, owner, source identity, crypto and filesystem leases,
  provider versions and teardown responsibilities. Keep privileged state
  under administrator control. Never trust a user-writable journal as
  privileged authorization.
- [ ] Resolve status, close, shutdown and recovery by live ownership, even
  after a restart, helper removal, upgrade or different current default.
  Preserve old Linux userspace sessions, native mappings without a recorded
  source and Mac sessions discovered outside Lurker. Mark uncertain legacy
  mode as unknown, correlate with the native owner and refuse unsafe inference.
  Keep normal busy-close, crash and explicit force policies distinct.
- [ ] Apply the [shutdown and reboot rule](../../SPECS/CATALOGS/PLATFORMS.md#shutdown-and-reboot)
  to all four modes. Never block, cancel or delay shutdown or reboot,
  request extra time, or wait for confirmation or credentials. Interactive
  filesystem authorization ends when shutdown or reboot begins. Use only
  existing authority for best-effort cleanup. Do not require a shutdown
  service or assume a final close runs before power is lost.

## Delivery order

1. Land the registry contract, migration tests and authority checks before
   either frontend can offer a new route. First make current Linux paths
   independently selectable and enforce explicit refusals on each target.
2. Qualify Linux login-user LUKS2 and LUKS1 separately. In parallel, audit
   actual authority on existing macOS and BSD paths. Gate each new adapter
   independently. Keep unavailable modes disabled with a reason.
3. Require security checks and native evidence for every advertised tuple.
   Update [architecture](../../SPECS/ARCHITECTURE.md), catalog, setup, build
   and test specifications with the corresponding implementation. Retire
   the current no-selector rule only when clients ship together. Update
   CLI help, generated action docs, README support matrix and migration notes.
   Verify every task before retiring completed plans. Keep unresolved work explicit.
