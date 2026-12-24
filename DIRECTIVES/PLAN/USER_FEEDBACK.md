# User feedback

## TODO: Desktop method selectors

Use an array of buttons for every method selector throughout the desktop,
across all tabs and actions. Replace method dropdowns with the existing
method button design. Preserve supported choices and default selections.

## TODO: Desktop File sidebar

Remove the grouping labels from the File sidebar. Show its menu items in
this order: **Encrypt**, **Decrypt**, **Recipients**, **Metadata**.

Merge **Recipient Export** and **Recipient Set** into one **Recipients**
menu item. Offer **Export** and **Set** within that item, routing to
`recipientExport` and `recipientSet`, respectively. Recipient List remains
scheduled for removal; Digital Signature moves to Utilities as described
below.

## TODO: Desktop file encryption credentials

- Use the existing desktop label **Keyfile** for GnuPG's **Passphrase File**
  and OpenSSL's **Shared Key**, including the corresponding Combined fields.
  Keep the backend formats explicit in the hints: GnuPG reads the shared
  passphrase from the first line; OpenSSL accepts a 32-byte AES key or
  64 hexadecimal digits.
- In GnuPG Combined encryption, use the existing expanding/collapsing design
  to choose **Keyfile** or **Passphrase**. Rename **New passphrase** to
  **Passphrase**. Expand only the selected input and submit only that source.
  Keep recipients available alongside either choice.
- Preserve OpenSSL Combined encryption's independent credential options:
  Keyfile, Passphrase and recipient certificates can be used together.
  The GnuPG source exclusivity does not apply to OpenSSL.
- Remove the standalone **Recipient List** action (`recipientList`). Keep
  recipient inputs for file encryption; browsing the GnuPG keyring belongs
  in GnuPG.

## TODO: Desktop digital signature utility

Move the desktop signing and signature verification actions from File to
Utilities. Combine them into one item named **Digital Signature**, with
**Sign** and **Verify** buttons inside the form. Keep GnuPG and OpenSSL CMS
as method buttons. Route the two choices to `signatureCreate` and
`signatureVerify`, respectively.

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
