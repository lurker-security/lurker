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
Support the documented version 4 and version 6 session-key packets and native GnuPG's version 5 authenticated form.
Check the payload cipher separately when its authenticated data header exposes that field.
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


## Recipient agent ownership

E04 and E05 need a separate native agent for each private recipient keyring.
Use `gpg_agent.py` to start each agent with the documented `--daemon COMMAND` interface.
The command stays active as the parent of that agent. `--no-detach` alone does not prevent a fork.
Record the parent PID, child PID, birth times, tool digests, and private directory identities.
Use `waitpid` to prove that the reported agent is a direct child. Interpret a child status only when the returned PID is nonzero.

Ask the selected native `gpgconf` for the socket path before launch.
Accept only an empty private home or its exact native hashed socket directory.
Do not assume that `HOME` or `XDG_RUNTIME_DIR` selects the socket directory.
Verify the socket inode and native peer UID before each protocol query.
On Linux, verify the listening socket creator PID against the command-mode parent.
Use the native BSD peer-credential interface on BSD systems.

To close an agent, query `GETINFO pid` and send `KILLAGENT` on the same held connection.
First recheck the original child birth time, parent ownership, and directory identities.
Require the acknowledgement, a reaped child, the parent exit, and absent private sockets.
The default agent exit policy requires exit 0.
E05 freezes an additional exit 2 before agent launch. Native GnuPG returns this status after earlier logged request errors.
Its successful recipient path can cancel the symmetric-credential request before using a private key.
Keep the actual status in the close record. Never infer clean resource removal from exit 2 alone.
Require all process, acknowledgement, socket, and directory proofs under either policy.
An absent acknowledgement, an early exit, a signal, or any other exit retains the fixture.
Remove only the empty socket directory for that exact home. Never remove its runtime parent.
Do not use `killall`, `gpgconf --kill all`, or an operator agent.

If a native product command remains active, do not request agent shutdown.
If startup or close ownership is uncertain, keep the original parent and private fixture.
Record the fixed failure class and startup stage. Do not record native agent output.
Do not repeat a close request after a failed or incomplete observation.

`test_gpg_agent_scope.py` checks ownership refusal, independent scopes, retained commands, and single-attempt close behavior.
`test_gpg_agent_native.py` checks two real native agents and their separate normal close operations.
Assign native GnuPG with `LURKER_LAB_GPG_TOOLS` as specified above.
These controls do not qualify the installed product. A VM control does not prove native Mac acceptance.

The native lifecycle references are:

- https://www.gnupg.org/documentation/manuals/gnupg/Agent-Commands.html
- https://www.gnupg.org/documentation/manuals/gnupg/Agent-Options.html
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/agent/gpg-agent.c
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/common/homedir.c
- https://man.dragonflybsd.org/?command=wait&section=2

## E04 implementation and tool controls

`file_catalog.py` defines E04. `gpg_recipients.py` executes it against the admitted installed CLI.
Require `file.gnupg-pq` for this case. Its absence must not block E01 or E03.
The development pilot keeps its eight cases. The full qualification catalog remains incomplete.

Use `gpg_recipients_fixture.py` to prepare two separate private keyrings and their owned agents.
Generate each key with the selected native GnuPG `pqc` profile. Export only the public keys.
Check the primary fingerprints and PQ encryption subkeys with the bounded public colon-record observer.
Accept the native LibrePGP Kyber identifier and the documented ML-KEM composite identifiers.
Check private key file permissions. Keep an empty third keyring for public-file encryption.
Use a short private fixture root to meet the native BSD socket path limit.
Bind that root to the case with its original device, inode, UID, and mode.

Run `keys --type gnupg` in Alice's keyring. Require her complete primary fingerprint in a bounded private output file.
Encrypt the pinned input with that fingerprint. Restore through the installed CLI and selected native GnuPG.
Encrypt again with both exported public files from the empty keyring.
Restore that output separately through Alice's and Bob's keyrings with both programs.
Compare all six restored files byte for byte. Check private permissions and unchanged input and ciphertext digests.

Observe the recipient packet prefix independently. Require one PQ recipient in the first output and two in the second.
Require integrity-protected encrypted data. Check AES-256 in each independent native decryption status.
When the encrypted data header exposes the cipher, check that field separately.
Header observations alone do not prove authentication. The independent restorations supply that evidence.
Require four product GnuPG invocations in Alice's realm, one in Bob's, and one in the empty realm.
Check confinement, the selected executable digest, and disabled autostart for all six invocations.

Close the two owned agents before removing the private keyrings. Preserve the short root and case work if ownership is unresolved.
Publish predefined observations and withheld-output records. Do not publish private keys or raw native command output.
Use the same successful operations under the Mac happy-only policy.

`test_gpg_recipients.py` uses inert CLI and GnuPG fixtures to check failure classification and cleanup.
`test_gpg_recipients_native.py` uses real native PQ cryptography and an inert CLI boundary.
It also requires independent restoration with both keys and refusal from the empty keyring.
These controls do not supply an installed-product receipt or native Mac acceptance.

The native public-key and packet references are:

- https://www.gnupg.org/documentation/manuals/gnupg/OpenPGP-Key-Management.html
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/doc/DETAILS
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/common/openpgpdefs.h
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/g10/build-packet.c

## E05 implementation and tool controls

`file_catalog.py` defines E05. `gpg_mixed.py` executes it against the admitted installed CLI.
Require both `file.gnupg-pq` and `file.gnupg-passphrase`. Their absence blocks only cases that need them.
Use the separate Alice, Bob, and empty keyrings from E04. Freeze the E05 agent exit policy before launch.

Generate a private first-line credential and a different ignored second line.
Put both lines and trailing NUL data in a private keyfile. Do not put credentials in arguments or environment variables.
Encrypt the pinned input once with both public files and the keyfile from the empty keyring.
Observe exactly two PQ recipient packets and one symmetric session-key packet.
Require AES-256, iterated and salted SHA-512 S2K, and a count of 65011712 in that packet.
Require wrapped session-key bytes and an integrity-protected payload.
Check AES-256 separately when the authenticated payload header exposes the cipher.

Restore separately with Alice's and Bob's private keyrings through the installed CLI and native GnuPG.
From the empty keyring, restore through the CLI with the keyfile, then with the entered first-line credential.
Restore once more through native GnuPG with the keyfile's first line.
Compare all seven restored files byte for byte. Check private output permissions.
Require the complete AES-256 decryption status in all three native reference operations.

On a VM, enter a different credential from the empty keyring.
Require a nonzero exit and the frozen supplied-passphrase diagnostic.
Require an absent destination and no private staging files. Keep raw terminal output withheld.
On the physical Mac, omit that operation and its wrong-credential fixture.

Require one product GnuPG invocation in Alice's realm and one in Bob's.
Require four in the empty realm on a VM, or three under the Mac happy-only policy.
Check selected executable digests, private homes, disabled autostart, and unchanged source digests.
Close the two owned agents and remove the private credentials only after verified terminal resource state.
Retain the fixture and owning records after any unresolved command, process, socket, or directory identity.

`test_gpg_mixed.py` checks the predefined failure assertions with inert CLI and crypto fixtures.
It includes wrong first-line handling, wrong S2K fields, wrong-credential acceptance, a missing diagnostic,
partial plaintext, leftover staging files, a damaged Bob restoration, and unsafe output permissions.
`test_gpg_mixed_native.py` runs the adapter with native PQ cryptography and an inert CLI boundary.
Assign its native tool with `LURKER_LAB_GPG_TOOLS` as specified above.
These controls do not qualify an installed Lurker artifact. A VM policy control does not supply native Mac acceptance.

The native mixed-envelope references are:

- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/g10/build-packet.c
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/g10/encrypt.c
- https://raw.githubusercontent.com/gpg/gnupg/gnupg-2.5.24/agent/gpg-agent.c

## CMS reference infrastructure

`cms_ber.py`, `cms_metadata.py`, and `cms_reference.py` supply the shared reference operations for the CMS cases.
E06, E07, and E08 use these reference operations.
Qualification selection and installed-product evidence remain required for all three cases.

Read the CMS structure with a bounded BER observer. Permit definite lengths and native streamed constructed values.
Limit an input to 16 MiB, 8192 nodes, and 24 nested levels. The pinned PDF fits these limits.
Reject truncated values, unclosed streams, values outside their parent, and trailing data.
Observe the authenticated content type and the content-encryption algorithm at their defined structural positions.
An AES object identifier inside ciphertext is not evidence of the content algorithm.
Check the nonce and authentication tag lengths. Check the tag length against its declared value.

For shared recipients, observe the KEK and password recipient types separately.
Record the key-wrap algorithm, wrapped-key length, key-identifier length, and password-derivation fields.
Decode the PBKDF2 iteration count and explicit or default PRF.
Keep salts, nonces, IV values, key identifiers, wrapped keys, and encrypted content out of the observations.
The observer accepts the implemented shared and KEM recipient types in the four-field envelope shape.
Other recipient or attribute forms need an explicit decoder before qualification.
Its `valid` field describes that shape. Each case must still compare the observed algorithms and counts with its frozen profile.

Use the selected setup receipt to identify the native OpenSSL executable and matching libcrypto.
The reference helper loads an explicit canonical library path. Check its SHA-256 and exact native version before use.
Pass a private request file to the helper. Put credentials in private files, never in arguments or environment variables.
Read only bounded login-owned regular files with private permissions. Reject links and nonregular inputs.
Use the public OpenSSL CMS APIs for encryption and decryption. Do not implement cryptographic primitives in the suite.
Clear reference configuration overrides inside the reference process. Do not change the operator's configuration.

For the current native password reference, use 1400000 iterations and OpenSSL's PWRI wrapping profile.
The wrapped file key uses its native AES-256-CBC profile. The content uses AES-256-GCM.
For the shared-key reference, supply exactly 32 raw bytes and use AES-256 key wrap.
Compare each restored payload byte for byte. Metadata alone does not prove authentication.

Do not publish reference plaintext until the native authenticated operation succeeds.
Recheck the request and library digests before writing a new private output.
Refuse an existing destination. Write the public observation only after the output is complete.
Bind that observation to the original request digest, library identity, action, mode, and output digest.
Keep native errors and credential bytes out of the public observation.

`test_cms_reference_native.py` checks real native key and password operations, the structural profiles,
wrong credentials, a changed authentication tag, and absent output after failed authentication.
Set `LURKER_LAB_CMS_TOOLS` to an absolute JSON manifest with `openssl` and `library` fields.
Copy the executable path and library observation from the setup receipt's ready `file.cms-shared` capability.
The library object supplies its canonical `path`, `sha256`, and `version`.
These optional controls skip without an assigned manifest. A skip supplies no native acceptance evidence.
The controls do not execute or qualify an installed Lurker artifact.

The CMS structure and native API references are:

- https://www.rfc-editor.org/rfc/rfc5652.txt
- https://www.rfc-editor.org/rfc/rfc5083
- https://www.rfc-editor.org/rfc/rfc5084
- https://docs.openssl.org/3.5/man3/CMS_decrypt/
- https://raw.githubusercontent.com/openssl/openssl/openssl-3.5.4/crypto/cms/cms_asn1.c

## E06 implementation and tool controls

`file_catalog.py` defines E06. `cms_shared.py` executes it against the admitted installed CLI.
Require the selected Python and OpenSSL executables and a ready `file.cms-shared` capability.
A missing provider blocks only its dependent cases. Obtain the CLI from the verified installation under the [installed-case prerequisite](PLAN.md#dependencies-and-limits).

Verify the native executable version and the selected reference library digest before credential generation.
Bind each product OpenSSL query to the selected executable and reference library digests.
Record only its query type and digest-match results. Do not record command arguments.
This proof identifies the selected executable and the reference library.
It does not identify the library mapped inside the product process. State that limit in the observation.

Generate one private passphrase and one random 32-byte key.
Write the same key as raw bytes and as 64 upper-case hex digits with a trailing CRLF.
Keep all credential files private. Keep their contents and digests out of public evidence.
Encrypt the pinned PDF separately with the passphrase, raw key, and hex key.
Require three private, nonempty outputs that differ from the input.

Observe AES-256-GCM at the content algorithm position, a 12-byte nonce, and a 16-byte authentication tag.
Require the encrypted content length to equal the pinned input length.
Require one password recipient with PBKDF2, 1400000 iterations, the native SHA-1 PRF, and AES-256-CBC wrapping.
Require one KEK recipient with AES-256 key wrap for each key output.

Restore the passphrase output through the CLI and the native reference helper.
Restore each key output through the CLI with both key representations and through the reference helper with the raw key.
Compare all eight restored files byte for byte. Require private output permissions.
For each native reference, verify its original request digest, library identity, mode, byte counts, and output digest.
Do not publish an invalid reference observation.

On a VM, attempt encryption with a 31-byte key.
Require a nonzero exit, the frozen key-length diagnostic, an absent output, and no private staging files.
On the physical Mac, omit that operation and its invalid-key fixture.
Require exactly nine product query pairs on a VM, or eight under the Mac happy-only policy.
Check that the input, credentials, and encrypted outputs did not change.
Remove private fixtures only after all their commands are terminal. Retain unresolved ownership records.

`test_cms_shared.py` uses inert CLI and reference fixtures to check the adapter's failure assertions.
Its controls cover profile fields, key representation, output permissions, invalid-key diagnostics,
partial output, leftover staging files, reference proof binding, independent plaintext comparison, and missing providers.
`test_cms_shared_native.py` uses real native CMS operations and the actual standalone reference helper.
Assign its native tools with `LURKER_LAB_CMS_TOOLS` as specified above.
These controls keep an inert installed-CLI boundary. They do not qualify an installed Lurker artifact.
A Mac policy control on a VM supplies no native Mac acceptance evidence.

## KEM recipient metadata controls

The CMS observer decodes RFC 9629 `KEMRecipientInfo` at its defined field positions.
Require the KEM other-recipient identifier and version 0. Decode eight required fields and the optional explicit UKM field.
Permit an issuer and positive serial number, or a bounded subject key identifier.
Observe algorithm identifiers, parameter forms, encapsulation length, KEK length, wrapped-key length, and UKM length.
Keep identifier values, issuer names, encapsulations, wrapped keys, and UKM bytes out of the observation.
An object identifier inside encapsulation data cannot replace the actual algorithm field.

`test_cms_kem_metadata.py` checks both identifier choices and mixed shared and KEM recipients.
It rejects unknown other-recipient types, unsupported versions, invalid lengths, and extra fields.
The observer does not select the case profile or prove decryption.

`test_cms_kem_native.py` checks real native envelopes with one ML-KEM-768 and one ML-KEM-1024 certificate.
Its controls require AES-256-GCM, 1088-byte and 1568-byte encapsulations, HKDF-SHA256, a 32-byte KEK,
and AES-256 key wrap. Restore independently with each private key and certificate.
Repeat with native subject key identifiers. Generate all keys in a private temporary directory.
Keep native output withheld. Do not change host or operator configuration.

Set `LURKER_LAB_CMS_KEM_TOOLS` to an absolute manifest path with the same fields as `LURKER_LAB_CMS_TOOLS`.
Assign it only after both `file.cms-mlkem-768` and `file.cms-mlkem-1024` are ready.
An absent assignment gives an explicit skip. These controls do not execute or qualify Lurker.
The native metadata controls supply no installed CLI or qualification evidence.

The KEM structure and native default references are:

- https://www.rfc-editor.org/rfc/rfc9629.txt
- https://raw.githubusercontent.com/openssl/openssl/openssl-3.6.0/crypto/cms/cms_asn1.c
- https://raw.githubusercontent.com/openssl/openssl/openssl-3.6.0/crypto/objects/objects.txt
- https://docs.openssl.org/3.6/man3/CMS_get0_RecipientInfos/

## E07 implementation and tool controls

`file_catalog.py` defines E07. `cms_recipients.py` executes it against the admitted installed CLI.
Require `file.cms-shared`, `file.cms-mlkem-768`, and `file.cms-mlkem-1024`.
A blocked KEM capability cannot block an independent shared-key or age case.
The fixed development pilot keeps its eight cases. The full qualification catalog must select E07.

Use `cms_certificates.py` to generate a private ML-DSA-65 certificate authority.
Generate a separate ML-KEM-768 key for Alice and an ML-KEM-1024 key for Bob.
Export each public key and issue its certificate with a distinct serial number.
Include subject key identifier and key encipherment extensions. Use a one-day validity period.
Run all seven native commands through the private process channel.
Bind each command to the selected executable and reference library digests before execution.
Clear configuration overrides in that child. Keep the operator's configuration unchanged.
Require private, nonempty fixture files and distinct private keys, public keys, and certificates.
Do not publish private key contents or digests.

Encrypt the pinned PDF once with both certificates.
Require one KEM recipient of each approved size, in addition to the frozen AES-256-GCM content profile.
Require issuer and serial identifiers, HKDF-SHA256, a 32-byte KEK, and AES-256 key wrap.
Check the encapsulation lengths separately. Require absent algorithm parameters and absent UKM in this profile.
Restore through the installed CLI with each private key and certificate separately.
Repeat both restorations through the native reference helper. Compare all four files byte for byte.
Require private ciphertext and restored file permissions.

The reference helper accepts a `recipient` mode only for decryption.
Its strict request includes one additional `certificate` path. Shared-key requests cannot include that field.
Read bounded private PEM files. Use the explicitly selected native library and its matching version.
Own each parsed private key and certificate until the CMS operation is complete, then free both objects.
Refuse every key-password request, including an empty password. Never prompt on an operator terminal.
Authenticate in memory before publishing a new output. Refuse an existing output.
Bind each reference observation to its request, library, mode, byte counts, and output digest.

Require three product version queries, one module-directory query, and two native certificate-decryption commands.
Lurker uses libcrypto for encryption and the matching OpenSSL CLI for private-key decryption.
Record these invocation types and digest-match results without arguments.
Check that the selected native files and all source, credential, certificate, and ciphertext digests did not change.
Remove private fixtures after terminal commands. Preserve unresolved process or directory ownership.
The same E07 happy operations apply on the physical Mac. Do not add rejection controls to that host.

`test_cms_certificates.py` checks private fixture generation and command digest binding.
`test_cms_recipients.py` checks the predefined E07 failure assertions with inert CLI and reference boundaries.
`test_cms_recipient_reference_native.py` checks real native recipient authentication, changed tags,
mismatched credentials, and protected private-key refusal. Failed authentication cannot create an output or observation.
`test_cms_recipients_native.py` checks the full adapter with real native cryptography and an inert installed CLI boundary.
Assign both native modules with `LURKER_LAB_CMS_KEM_TOOLS` as specified above.
These controls do not qualify an installed Lurker artifact. A Mac policy control on a VM supplies no native Mac acceptance.

The native recipient reference APIs are:

- https://docs.openssl.org/3.6/man3/PEM_read_bio_PrivateKey/
- https://docs.openssl.org/3.6/man3/CMS_decrypt/

## E08 implementation and tool controls

`file_catalog.py` defines E08. `cms_mixed.py` executes it against the admitted installed CLI.
Require the same shared and two KEM capabilities as E07. Keep unrelated file cases independent.
Use E07's private certificate fixtures. Generate a separate passphrase and a random 32-byte shared key.
Write the reference passphrase and raw key to private files. Do not publish their contents or digests.

Encrypt the pinned PDF once with the passphrase, shared key, and both certificates.
Require exactly two KEM recipients, one KEK recipient, and one password recipient.
Check both KEM sizes and the complete E06 key and password profiles against the same content profile.
An extra recipient or a missing credential type fails the profile assertion.

Restore separately through the CLI with Alice's key, Bob's key, the raw shared key, and the entered passphrase.
Repeat all four restorations through the private native API references.
Compare all eight files byte for byte. Require private output permissions and bound reference observations.
Use the OpenSSL CLI route for both product private-key decryptions.
Use the library route for encryption and product shared-credential decryption.

On a VM, generate a different passphrase after the correct restorations.
Require a nonzero exit and one frozen unlock or authentication diagnostic.
Require an absent destination and no private staging files. Keep native errors withheld.
On the physical Mac, omit that operation and do not generate its wrong credential.
Require six version queries, four module-directory queries, and two certificate-decryption commands on a VM.
Under the Mac policy, require five version queries and three module-directory queries.
Require zero other invocations under both policies. Check all source and credential digests before cleanup.

For native tool controls, `NativeCMS.encrypt_envelope` adds certificates and shared credentials to one partial envelope.
Use the public OpenSSL APIs and retain each parsed certificate until the envelope is freed.
Transfer each shared credential allocation only after its native add operation succeeds.
Permit one to eight bounded recipients. Reject empty selections and invalid shared credentials before native encryption.
The existing request-file schema still selects one decryption credential at a time.

`test_cms_mixed.py` checks the predefined failure assertions with inert CLI and reference boundaries.
`test_cms_mixed_reference_native.py` checks four real native reference restorations and failed authentication without publication.
`test_cms_mixed_native.py` checks the full adapter with real native cryptography and an inert installed CLI boundary.
Assign both native modules with `LURKER_LAB_CMS_KEM_TOOLS` as specified above.
These controls do not qualify Lurker. A Mac policy control on a VM supplies no native Mac acceptance.

The native recipient-addition API is:

- https://docs.openssl.org/3.6/man3/CMS_add1_recipient_cert/

## E09 implementation and tool controls

`file_output_recipe.py` defines a separate E09 case key for each file backend on each host.
`file_output.py` executes each case against the admitted installed CLI. Verify the package and its installed files before running E09.
Require only Python for embedded age, Python and GnuPG for GnuPG, or Python and OpenSSL for CMS.
Require `file.gnupg-passphrase` for GnuPG and `file.cms-shared` for CMS.
A missing optional backend cannot block the independent age case.
The fixed development pilot keeps its eight cases. The full qualification catalog must select all three E09 variants.

Use a private copy of the pinned PDF and a new case passphrase.
Check encryption and decryption separately. Before each successful operation, create a distinct regular destination.
Keep that original destination open through the operation. Invoke the installed CLI with `--force`.
Require a different destination inode, one link, login-user ownership, and mode 0600.
Read the original inode through its open descriptor. Require its original bytes, mode, owner, and modification time.
This check rejects an in-place overwrite, including one that precedes a later rename.
Require nonempty ciphertext that differs from the input and from the original destination.
Require the restored PDF to match the pinned input byte for byte. Require unchanged operation inputs.
E01, E03, and E06 supply the separate cryptographic profile and reference checks.

On each VM, run eight refusal cases in each direction:

1. An existing regular destination without `--force`.
2. The input path as the forced destination.
3. A hard link to the input as the forced destination.
4. A symbolic link to the input as the forced destination.
5. A symbolic link to a different fixture as the forced destination.
6. A dangling symbolic link as the forced destination.
7. A directory with a child file as the forced destination.
8. A FIFO as the forced destination.

Create a separate private cell and input copy for each refusal. Do not use an external path as a link target.
Supply no passphrase to these operations. Require completion without a credential prompt, a nonzero exit,
and the frozen same-file or existing-output diagnostic. Require no additional backend invocation.
Compare bytes, inode identity, type, owner, mode, link count, and modification times before and after refusal.
Check symbolic-link identity and its target separately. Check the directory entry set and its child bytes.
Require no private staging files after each refusal and each successful publication.

Use bounded observations from `file_objects.py`. Do not follow symbolic links or read FIFOs or devices.
Limit a regular file observation to 16 MiB and a directory entry observation to 1024 entries.
Hash entry names instead of publishing them. Limit the staging scan to 10000 entries and 32 directory levels.
Keep passphrase bytes and native output out of published evidence.
Require exactly two confined GnuPG invocations or two OpenSSL version and module-directory query pairs.
Check private service absence before fixture removal. Preserve unresolved process ownership.

On the physical Mac, omit all refusal operations and their fixtures. Use only successful forced publication.
`test_file_output.py` checks the adapter with an explicitly inert CLI and inert optional providers.
Its fault controls check unchanged objects, atomic replacement, source preservation, output permissions,
exact restored bytes, diagnostic classes, staging absence, and backend invocation counts.
Run these controls, `test_file_objects.py`, and `test_file_output_recipe.py` on the native VMs.
They supply native filesystem and tool-policy evidence. They do not qualify an installed Lurker artifact.
A Mac policy control on a VM supplies no native Mac acceptance.

## E10 implementation and tool controls

`file_truncated_recipe.py` defines one E10 key per backend and host.
`file_truncated.py` executes each VM case against the admitted installed CLI.
Use the same independent Python, GnuPG passphrase, and CMS shared-provider requirements as E09.
Keep B05 admission. Keep the eight-case development pilot unchanged.

Encrypt a private copy of the pinned PDF with a new passphrase.
Require a private, nonempty ciphertext of more than 64 bytes, bounded at 16 MiB.
Restore that complete ciphertext first. Compare the restored PDF byte for byte and require mode 0600.
Require unchanged source and ciphertext identities and digests before creating a damaged copy.
A failed baseline cannot supply a valid truncation test.

Create three separate private copies of the original ciphertext:

1. Keep its first eight bytes.
2. Keep half its bytes, rounded down.
3. Remove its final byte.

Check the exact prefix bytes and length before each operation. Require a new, absent destination.
Decrypt each copy with the same passphrase through the private terminal channel.
Require a nonzero exit and a frozen read, unlock, or authenticated-payload error class for that backend.
Do not accept an unrelated dependency or authorization error as a decryption error.
Keep native command output withheld. Publish only the declared diagnostic matches.
Require an absent destination, including absence of a dangling symbolic link.
Require no private staging files and no partial plaintext after each rejection.
Compare every original and damaged input with its saved identity and digest after each operation.
Include the valid baseline plaintext in these preservation checks.

Require exactly five confined GnuPG invocations or five OpenSSL version and module-directory query pairs.
Verify private service absence and remove the private fixtures only after terminal commands.
Retain unresolved process ownership. A timeout cannot supply a successful rejection result.

The current physical Mac permits happy cases only. Keep its three E10 keys visible with the
`negative-policy-blocked` variant. Return a setup block with the `physical-mac-happy-only` policy.
Do this before installed-product lookup, provider selection, credential generation, or private payload creation.
Do not execute a truncated decryption there. Do not report this policy block as a pass or completed coverage.

`test_file_truncated.py` uses explicit inert formats and providers to check the predefined failure assertions.
It covers the baseline, private permissions, all truncation sizes, partial or empty output, dangling output links,
leftover staging files, changed inputs, unclassified errors, false success, and incorrect backend counts.
`test_file_truncated_native.py` repeats the adapter controls with actual upstream ciphertexts on native VMs.
Use real GnuPG passphrase operations and native CMS password operations.
Require GnuPG's authenticated completion status as well as its exit status before reading a reference output.
The age control uses a fresh private hybrid identity below the inert CLI boundary.
It checks real encrypted truncations. It does not check Lurker's age passphrase profile.

Set `LURKER_LAB_FILE_TOOLS` to an absolute JSON manifest path for the optional native controls.
Supply the selected `age`, `age-keygen`, `gpg`, and `openssl` executable paths, and the CMS `library` object.
Use the ready setup observations. The library object contains its canonical `path`, `sha256`, and `version`.
An absent manifest gives four explicit skips. A skip supplies no native acceptance evidence.
All controls retain an inert installed-CLI boundary and map native refusals to the declared fixture diagnostics.
They do not qualify an installed Lurker artifact or prove its native diagnostic mapping.
A Mac policy control on a VM supplies no native Mac acceptance.

The [SSH development recipe](recipes/file-encryption.json) builds and exercises the CLI on a selected host. The installed-package cases use the candidate binary instead.
