# Standalone source test jobs

Use this optional runner for selected-host source jobs and custom JSON recipes. The three standard commands do not use this runner. For installed package QA use the [package console](ROUND.md#package-console).

The coordinator deploys one exact Git commit into private `/tmp/lurker-matrix-<uid>/runs/<job-id>/source` trees. Existing guest checkouts and installed Lurker are untouched. The example inventory uses eleven generic SSH aliases. Supply your private JSON inventory with `start --inventory PATH` or configure those aliases; authentication uses the caller's SSH configuration and agent. No credentials are copied to guests.

Run from the repository with its user-managed Python:

```bash
python tools/standalone/remote/remote-test.py start --hosts archlinux,freebsd,netbsd,dragonflybsd,openbsd --suite core
python tools/standalone/remote/remote-test.py collect RUN_ID
python tools/standalone/remote/remote-test.py log RUN_ID rust-check --host openbsd
python tools/standalone/remote/remote-test.py cancel RUN_ID --host freebsd
```

`start` returns a run ID immediately. A detached local dispatcher limits simultaneously active remote jobs (default two); each job also runs detached from SSH. `collect`, `inspect`, and `resume` collect persisted results without restarting jobs. Observation errors remain incomplete. Process identity is checked with its recorded start signature; a missing/replaced runner is reported incomplete rather than left running or assumed passed. The local manifest, summary, uploaded source, and dispatcher log live in ignored `target/remote-test/RUN_ID/`. The run is pinned to its original commit even if the local branch advances. Uncommitted edits are never deployed.

`core` runs core, CLI and helper compilation/unit tests. `workspace` also includes the desktop. Both are **build-only suites**: packaging and installed-artifact tests are explicitly skipped and no runtime encryption support is claimed. Custom `--spec recipe.json` supplies commands for backend build, packaging and disposable native CLI tests. For example:

```json
{
  "suite": "arch-native",
  "privilege_route": "unprivileged",
  "inner_filesystem": "btrfs",
  "stages": [
    {"name": "rust-build", "commands": [["cargo", "build", "--manifest-path", "lurker/Cargo.toml", "-p", "lurker-cli"]], "timeout": 1800},
    {"name": "native-tests", "blocked": "replace with the reviewed disposable CLI test command"}
  ],
  "artifacts": ["debug/lurker"]
}
```

Commands are argv arrays, run in the verified source tree with stdin closed; no shell interpretation is added. `{python}` resolves to the remote job's selected interpreter. Native test scripts obtain `LURKER_TEST_JOB_DIR`, `LURKER_TEST_SOURCE_COMMIT` and `CARGO_TARGET_DIR`. They must use only owned disposable files/devices and clean up their own sessions. Never run runtime encryption or destructive suites on endeavour. Recipes and logs must not contain credentials. A missing required implementation or prerequisite uses `blocked`, not `skip`.

Native storage stages should set `"preserve_on_timeout": true`. A timeout or
cancellation then stops observation without signaling or waiting for the owned
operation. The stage reports its retained PID, launch command and observed process
start signature, and the job fails while keeping its host lock. Its log hash is a
snapshot because the retained operation may keep writing. Reconcile the live
operation, storage and lock explicitly before starting another job. Ordinary
process-group termination also has bounded waits; a child surviving termination
is reported and retains the lock instead of blocking the runner indefinitely.

This build-only command does not qualify installed packages. Use the [round procedure](ROUND.md) for installed-product tests. Both commands start on prepared hosts. The administrator supplies any missing host prerequisites.

Harness verification (no SSH or encryption operations):

```bash
python -m unittest discover -s tools/standalone/remote/tests -p test_remote_test.py
```
