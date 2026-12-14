# Single-file encryption

The CLI encrypts or decrypts one regular file per operation as the invoking user.
Shared credentials and public recipients support personal transfers and sharing.
Treat existing archives as opaque bytes. Exclude archive creation, compression,
key management and desktop file selection.

## Commands and behavior

- Use `lurker encrypt --type age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT` and `lurker decrypt --type age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT`. Require a backend and explicit input and output paths. The OpenSSL type means CMS.
- Use `--passphrase` without a value. Confirm it on encryption. Use `--key-file FILE` for a shared credential where supported.
- Repeat `--public-key RECIPIENT` for multiple recipients. Supply an age recipient file with one key per line, a GnuPG fingerprint or single-key file, or a CMS certificate. Use existing keys without importing recipient files.
- For decryption, use `--private-key FILE` for an age identity or CMS private key and `--certificate FILE` when needed. GnuPG resolves its own private key.
- `lurker keys --type gnupg` lists encryption-capable keys and full fingerprints. Recipient encryption additionally requires `--require-pqc-encryption` and a compatible recipient.
- Validate the selected backend and credential combination before creating output. Accept regular file inputs, including existing archives as opaque bytes. Publish successful output with a private, same-directory staging file and atomic no-clobber behavior. Preserve existing destinations unless `--force` is supplied, reject input/output aliases, and discard failed staged output. A backend failure must leave the original input intact.
- Put file operations in `lurker-core` and route them from the CLI separately from the volume command and helper protocol. Run all file operations as the invoking user. Render CLI help for supported credential choices and missing dependencies. Keep the GUI, helper protocol, archive handling, filesystems, and power-loss testing outside the file command scope.

## Backend implementation

| Backend | Implementation | Supported credentials |
| --- | --- | --- |
| age | Use the pinned Rust `age` crate in core with its streaming APIs. Retain standard `.age` interoperability with both upstream CLIs. Require native or tagged post-quantum age recipients for encryption. Keep legacy and SSH identity support for decryption. | Use either an entered passphrase or public recipients. Do not combine them or use a shared keyfile. Accept a matching private identity file on decryption and prompt when it is protected. |
| GnuPG | Invoke installed `gpg` with structured status and parse `--with-colons` output for listing. Use full key fingerprints and direct `--recipient-file` for existing public files. Disable automatic key retrieval and implicit encrypt-to recipients. Keep ordinary GnuPG keyring and agent integration. Suppress automatic output compression in Lurker-created files. | An entered passphrase or first line of `--key-file` counts as one shared option. Accept multiple public recipients, alone or with that shared option. Pass secrets through an inherited pipe or pinentry. |
| OpenSSL CMS | Use AES-256-GCM `AuthEnvelopedData`. Use the installed OpenSSL CLI for private-key decryption. Use the matching `libcrypto` for all encryption and shared-credential decryption. Require ML-KEM-768 or ML-KEM-1024 for encryption certificates. Resolve a supported OpenSSL implementation explicitly on LibreSSL hosts. | One optional passphrase, one optional 32-byte AES keyfile, and any number of X.509 public certificates. Allow any nonempty combination when encrypting and one matching credential when decrypting. Accept 32 raw bytes or 64 hex digits with at most one trailing line ending for the AES keyfile. |

For the CMS adapter, use public OpenSSL APIs to add the selected certificate, KEK, and password recipient entries to a partial authenticated AES-GCM envelope, and public CMS APIs to open it. Pass secrets in memory and use 1,400,000 password-recipient PBKDF2 iterations with CMS-compatible parameter encoding. Keep certificate-only CLI passphrases on stdin. Confirm interoperability in both directions between CLI-created and library-created CMS envelopes. Do not route secret values through argv, environment variables, or log output. Scope installed-tool and library paths to unprivileged file operations. Keep age available without an installed `age` command and keep missing GnuPG or OpenSSL local to the selected backend.

The [environment index](../ENVIRONMENT_SETUP/README.md) covers external tooling. See the [file encryption cases](../TEST_SUITES/FILE_CRYPTO.md) for qualification.
