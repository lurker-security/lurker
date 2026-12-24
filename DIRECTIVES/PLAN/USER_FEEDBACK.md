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
