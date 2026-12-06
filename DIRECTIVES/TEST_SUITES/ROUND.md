# Round procedure

The following commands specify the interface for the future coordinator.
Run them from a clean clone with the project Python, Git, and OpenSSH.

```sh
python scripts/test-round.py run --config site.toml --commit HEAD
python scripts/test-round.py collect --config site.toml --round ROUND_ID
python scripts/test-round.py report --round ROUND_ID --output-root ./target/test-rounds
```

`run` resolves a committed revision, prints a new round ID, and waits for the report.
`collect` resumes observation and evidence transfer for that round.
`report` renders the verified local evidence without SSH.
All three commands run without prompts, model services, or AI agents.
Start a full round for every committed change and each build submitted for qualification.
A clean clone can use its local HEAD, including a commit absent from the remote repository.
The CI entry point uses the same command, site file and exit codes as an operator.
A path filter or a previous successful round cannot replace this round.

Use a UTC timestamp and a random 128-bit suffix for the round ID.
Generate the suffix once. Reuse the recorded ID for collect and report.
Keep the planned checkout across an SSH interruption. A new build gets a new round ID.

## Plan and dispatch

1. Resolve the product and suite revisions to full Git object IDs.
2. Freeze the merged inventory, recipe digests, fixture manifest, and expected case list.
3. Write the round manifest locally before the first SSH connection.
4. Create a Git bundle with a named reference to the product commit.
5. Transfer the bundle to each host. Verify its SHA-256.
6. Clone the bundle into a new directory under `source_root/ROUND_ID`.
7. Check out the exact commit with a detached HEAD. Verify the tree ID and clean worktree.
8. If the suite revision differs, deploy its verified tree separately.
9. Use the target setup recipe before any command that needs its tools.
10. Build the candidate on each of the eleven hosts.

Probe native identities in a read-only first pass. Check for duplicate identities before installation on the reachable hosts.
Check each late identity against the saved inventory before setup. Preserve any earlier terminal evidence.
Acquire the host lock before changing its setup. Bootstrap shell-level prerequisites before clone.
Freeze all remaining dependencies before build. Verify setup again after a reboot into a selected kernel cohort.
Never reuse a historical checkout or fetch a moving branch during a round.
Use an exclusive host lock across accounts, aliases, reboots, and dispatcher restarts.
Bind the lock to the round, host identity, worker instance, and boot identity.
A live or uncertain owner blocks a new job.

## Host sequence

| Phase | Required result |
| --- | --- |
| Preflight | Record OS, release, architecture, boot ID, UID, tools, mounts, devices, packages, and current sessions. Verify the host profile. |
| Capacity | Measure free space for source, cache, fixtures, results, temporary files, and package installation. Record RAM and swap. Reserve the recipe peak plus its minimum free space on each filesystem. |
| Build | Use the verified source and lockfiles. Compile on the target as the login user. Record compiler paths, versions, flags, native dependency digests, and output hashes. |
| Test | Run the build, smoke, product, and regression cases in dependency order. Use one storage case at a time on each host. |
| Cleanup | Close owned sessions normally. Compare the final inventory with preflight. Retain identified failed fixtures and any uncertain lease. |
| Collect | Publish host evidence on the host. Copy it to the coordinator. Verify every listed file before report publication. |

Use a fresh Cargo target directory for each product revision and build identity.
A native build cache requires matching source, target, compiler, flags, upstream inputs, and patches.
Repeat the required native build commands even when a dependency cache matches.
Keep results on a filesystem outside the mounted test fixture.
Monitor free space during the job. Stop new allocations at the recipe limit.

## Failure and interruption

Give every recipe an argv list, expected exit, assertions, deadline, log destination, and dependency list.
Use a fixed locale and UTC. Keep the real OS clock and secure random generator for product operations.
Never put generated secrets in argv, logs, or the report.
Use private pipes or the tested terminal prompt for credentials.

Commit the job identity on the host before launch. Use one launch token per host and round.
On reconnect, read the persisted token and worker state before any dispatch decision.
Poll a live worker. A failed SSH probe leaves its state unknown.
Collect terminal receipts without rerunning tests. Preserve the first failed observation.
Use a new round ID for a new test attempt.

For a timeout during storage I/O, stop observation at the deadline.
Keep the lock, process identity, fixture, and native resource state.
Do not force an unmount, detach a provider, or reboot to obtain a terminal result.
Stop dependent cases. Continue work on independent hosts.
At the fixed collection deadline, publish the partial report with all planned hosts.
A later collection can publish a new report revision from the same round.
