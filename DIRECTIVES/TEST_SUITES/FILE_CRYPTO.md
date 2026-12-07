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

## E02 implementation and tool controls

`tools/lurker-lab/src/lurker_lab/suites/file_catalog.py` defines the E02 recipe.
`age_recipients.py` executes its assertions against the admitted installed CLI.
The eight-case development pilot does not select E02. The full qualification catalog remains incomplete.

Generate two hybrid identities with the selected native `age-keygen`.
Write each public recipient to a separate file. Encrypt once with both recipients.
Restore with each identity through the installed CLI. Repeat both restorations with the selected upstream `age` tool.
Compare all four outputs with the pinned input, byte for byte. Check the private file permissions.
Use the bounded independent header observer to require two `mlkem768x25519` recipient stanzas.
Permit one ignorable `-grease` stanza from the Rust library. Reject every other recipient type.
Check the encapsulation and wrapped-key lengths. The observer does not prove authentication; the independent restorations supply that evidence.

On VMs, generate a classical identity in the same private case directory.
Require the frozen post-quantum diagnostic, a nonzero exit, an absent destination and no private staging files.
On the physical Mac, omit this refusal and its classical fixture. Use only the happy paths.
Keep native command output in memory. Publish only the declared diagnostic matches and execution metadata.
Remove the case credentials and payloads after terminal commands. Retain them when process ownership is unresolved.

Run the tool controls on an assigned native build host. These controls use an inert CLI fixture and do not qualify Lurker.
For controls with real upstream cryptography, set `LURKER_LAB_AGE_TOOLS` to an absolute JSON file path.
Supply only the resolved `age` and `age-keygen` executable paths in that JSON object.
Use the selected setup receipt to identify the executables and their versions.

```sh
LURKER_LAB_AGE_TOOLS=/absolute/native-age-tools.json \
PYTHONPATH=tools/lurker-lab/src \
python -m unittest discover -s tools/lurker-lab/tests/suites -p test_age_recipients_native.py
```

The optional controls skip when no tools are assigned. A skip supplies no native acceptance evidence.
The VM control for the Mac happy-only policy supplies policy evidence only. It does not supply native Mac acceptance.

The independent format references are:

- https://raw.githubusercontent.com/FiloSottile/age/v1.4.0/internal/format/format.go
- https://raw.githubusercontent.com/FiloSottile/age/v1.4.0/pq.go

## E03 implementation and tool controls

`file_catalog.py` defines the E03 recipe. `gpg_passphrase.py` executes it against the admitted installed CLI.
The full qualification catalog must select this recipe. The development pilot keeps its eight cases.

Encrypt the pinned input once with an entered passphrase. Use a different passphrase for the keyfile run.
Put that credential on the first line of the keyfile. Add a different second line and trailing NUL data.
Restore the first output through the CLI and native GnuPG. Restore the second output through both programs with the first-line credential.
Restore the second output again through the CLI with the keyfile. Compare all five restored files byte for byte.
Check private permissions and unchanged source digests. Keep every command output withheld.

Observe the OpenPGP packet prefix independently. Require AES-256, iterated and salted SHA-512 S2K, and a count of 65011712.
Check the payload cipher separately for version 2 encrypted data packets.
Require a complete native GnuPG decryption status line that confirms AES-256.
Accept the documented legacy status form and the later zero compliance field. Reject embedded status text and duplicate complete lines.
The packet observer does not authenticate ciphertext. Successful independent decryption and byte comparison supply that evidence.

Use a fresh private home and temporary directory. Select an explicit non-default keyring below that home.
GnuPG can select a per-user runtime socket directory independently of `HOME`.
Put a case-owned GnuPG wrapper first on `PATH`.
The wrapper invokes the selected native executable with `--no-autostart` and checks its digest.
Require five product invocations with confined homes. Do not start or stop an operator agent.
E04 and E05 require separate recipient and agent fixtures.
Before cleanup, inspect all private trees for sockets. Preserve the trees and host ownership if a process, socket or directory identity remains unresolved.
Use the same happy operations on the physical Mac. Do not change its global configuration.

For native tool controls, set `LURKER_LAB_GPG_TOOLS` to an absolute JSON file path.
Supply one `gpg` field with the resolved executable path from the selected setup receipt.
Run `test_gpg_no_agent_native.py` to check operation without autostart.
Run `test_gpg_passphrase_native.py` to check E03 with real native cryptography and an inert CLI fixture.
These optional controls skip without an assigned tool. They do not qualify an installed Lurker artifact or provide native Mac acceptance when run on a VM.

The independent format and status references are:

- https://www.rfc-editor.org/rfc/rfc9580.html
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/doc/DETAILS
- https://www.gnupg.org/documentation/manuals/gnupg/GPG-Configuration-Options.html


The [SSH development recipe](recipes/file-encryption.json) builds and exercises the CLI on a selected host. The installed-package cases use the candidate binary instead.
