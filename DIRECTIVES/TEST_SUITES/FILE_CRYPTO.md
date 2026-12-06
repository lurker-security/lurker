# Individual file tests

Run the installed CLI as the login user on all eleven hosts. Use an isolated GnuPG home per recipient.
Generate private credentials for this case only. Use a pinned PDF as input.
Record the input length and SHA-256. Compare the restored file byte for byte.

| ID | Encryption input | Required observation |
| --- | --- | --- |
| E01 | age passphrase | Restore with the passphrase. Reject the wrong passphrase. |
| E02 | Two age post-quantum recipient files | Restore once with each private identity. Reject a classical recipient for new encryption. |
| E03 | GnuPG passphrase, then a passphrase file in a separate run | Restore each output with its passphrase. Restore the second output with the keyfile. Use only its first line. |
| E04 | GnuPG fingerprint, then two public files | Check the fingerprint in `keys --type gnupg`. Restore with each enrolled keyring in isolation. |
| E05 | GnuPG with two recipients and a passphrase file | Restore with each recipient and with the shared credential. Reject the wrong passphrase. |
| E06 | OpenSSL CMS passphrase, then shared key in a separate run | Restore with each matching credential. Test the 32-byte raw key and its 64-digit hex encoding. Reject an invalid key length. |
| E07 | Two CMS recipient certificates | Use one ML-KEM-768 and one ML-KEM-1024 key. Restore independently with each private key and its certificate. |
| E08 | CMS passphrase, shared key and two certificates | Restore four times, once per credential. Reject the wrong passphrase. |
| E09 | Each backend with an existing output file | Without `--force`, require rejection and the original bytes. With `--force`, require replacement of a distinct regular file only. Check for private staging files after failure. |
| E10 | Truncated ciphertext from each backend | Require a decryption error. Require an absent destination and no partial plaintext. Check that the source digest is unchanged. |
| E11 | Missing GnuPG, then missing OpenSSL in isolated tool configurations | The affected backend returns its dependency error. Embedded age still restores its payload. |

Check the AES-256-GCM CMS envelope, the GnuPG packet profile and the age recipient type against `../LLM/ENCRYPTION.md`.
Use structured metadata or an independent decoder for these assertions. Never compare randomized ciphertext to fixed bytes.
Verify private output permissions. Verify absence of new output and temporary plaintext after each expected rejection.
Never use an operator keyring, network key lookup, private key dump or recorded terminal password.

`scripts/test-file-encryption-cli.py` supplies the existing PDF, terminal and multiple-recipient controls.
Pass the installed binary explicitly. Its global prerequisite check can stop all three backends.
In the new suite, attach each capability check to its own cases. A missing CMS provider blocks E07 and E08.
It cannot cancel E01. Record the actual executable and matching library versions for each external backend.


The [SSH development recipe](recipes/file-encryption.json) builds and exercises the CLI on a selected host. The installed-package cases use the candidate binary instead.
