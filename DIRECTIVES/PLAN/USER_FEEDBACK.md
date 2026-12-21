# Test Suites feedback

## TODO

### GnuPG recipient addition

Use this rule in the Test Suites configuration. Keep the host list in the
configuration file. Do not put the list in the test driver.

```toml
[gnupg.add_recipients]
case = "A02"
variant = "gnupg-add"
exclude = ["archlinux", "debian", "ubuntu", "fedora"]
reason = "Installed GnuPG lacks --add-recipients."
```

On the four listed hosts, skip this variant before fixture preparation.
Keep the case in the report. Show `NOT APPLICABLE` and the configured reason.
Exclude it from the pass rate. This result does not prevent a `PASS` verdict.

Run this variant on all other hosts. Keep all other GnuPG cases unchanged.
Review the list when a host receives a GnuPG update.

### Abort a test round

Add this command to the coordinator.

```bash
lurker-test abort --round ROUND_ID
```

Stop new tests and active workers for the specified round only.
Release the round's resources when safe. Keep completed results and
evidence. Generate a partial report that identifies the interrupted round.
