# GnuPG recipient addition

## TODO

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
