# Test Suites feedback

## GnuPG recipient addition

The configuration is in `tools/conf/test-exclusions.toml`.
All four host reports show the configured reason. The excluded action
has no start time, steps or fixture evidence. Each of the eleven hosts
keeps all eleven A02 keys. The combined report passed verification.

Use this rule in the Test Suites configuration. Keep the host list in the
configuration file. Do not put the list in the test driver.

```toml
[[exclusions]]
hosts = ["archlinux", "debian", "ubuntu", "fedora"]
cases = ["A02"]
variant = "gnupg-add"
reason = "Installed GnuPG lacks --add-recipients."
```

On the four listed hosts, skip this variant before fixture preparation.
Keep the case in the report. Show `NOT APPLICABLE` and the configured reason.
Exclude it from the pass rate. This result does not prevent a `PASS` verdict.

Run this variant on all other hosts. Keep all other GnuPG cases unchanged.
Review the list when a host receives a GnuPG update.

## Abort a test round

The command and the local checks are complete. The installed command and
collection preserved all eleven reports from the stopped round. Recovery
released the remaining locks. A second check stopped a live Ubuntu pilot.
It kept the finished cases and the exclusion. It restored the installation
and released the lock. Both partial report revisions passed verification.

Add this command to the coordinator.

```bash
lurker-test abort --round ROUND_ID
```

Stop new tests and active workers for the specified round only.
Release the round's resources when safe. Keep completed results and
evidence. Generate a partial report that identifies the interrupted round.
