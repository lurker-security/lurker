# Standalone source test jobs

Use this optional runner for selected-host source jobs and custom JSON recipes. The three standard commands do not use this runner. For installed package QA use the [package console](ROUND.md#package-console).

The coordinator deploys one exact Git commit into private `/tmp/lurker-matrix-<uid>/runs/<job-id>/source` trees. Existing guest checkouts and installed Lurker are untouched.

Use the same private [site.toml](../ENVIRONMENT_SETUP/INVENTORY.md) as Setup, Build and QA.
Pass its path with `--config` and select one or more host IDs with `--hosts`.
The file lists all eleven hosts. Only selected hosts receive jobs.
The runner uses the caller's OpenSSH configuration and agent.
The site file and credentials stay on the coordinator.

The site provides `parallel_hosts`, each host's `build_jobs` and its tool paths.
Use `--concurrency` or `--build-jobs` to override those limits for one run.
The default remote cache is `<host cache_root>/remote-test`. Use `--cache-root` to override it.

An explicit Python path takes precedence. The DragonFly default is
`/usr/local/bin/python3.12`. On macOS a configured uv must find managed Python
3.15 offline. Other configured uv installations must find a compatible managed
Python offline. The minimum Python version is 3.11.
The runner uses the system Rust tools on DragonFly and OpenBSD unless the site
specifies paths for Cargo or rustc.

Run from the repository with its user-managed Python:

```bash
python tools/standalone/remote/remote-test.py start --config /path/to/site.toml --hosts archlinux,freebsd,netbsd,dragonflybsd,openbsd --suite core
python tools/standalone/remote/remote-test.py collect RUN_ID
python tools/standalone/remote/remote-test.py log RUN_ID rust-check --host openbsd
python tools/standalone/remote/remote-test.py cancel RUN_ID --host freebsd
```

`start` returns a run ID immediately. A detached local dispatcher limits simultaneously active remote jobs; each job also runs detached from SSH. `collect`, `inspect`, and `resume` collect persisted results without restarting jobs. Observation errors remain incomplete. Process identity is checked with its recorded start signature; a missing/replaced runner is reported incomplete rather than left running or assumed passed. The local manifest, summary, uploaded source, and dispatcher log live in ignored `target/remote-test/RUN_ID/`. The run is pinned to its original commit even if the local branch advances. Uncommitted edits are never deployed.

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
