# Single-file encryption

`lurker` reads one regular input file and produces one output file. The
[CLI](../../../lurker/crates/lurker-cli/src/file_cli.rs) calls the
[file encryption module](../../../lurker/crates/lurker-core/src/file_crypto/mod.rs)
as the invoking user. The operation does not mount a volume, start the
desktop helper or request elevation. An archive is an opaque byte stream.
The file commands do not pack, unpack or compress archives.

## Encryption profiles

The [single-file tables](README.md#single-file-encryption) cover age,
GnuPG OpenPGP and OpenSSL CMS on all eleven targets. Lurker embeds age
and uses installed GnuPG and OpenSSL. The fixed profiles use upstream
formats. There is no additional Lurker-specific format or experimental
backend.

- **age** uses its standard payload and passphrase profiles. New recipient
  encryption requires hybrid post-quantum native or tagged age keys.
- **GnuPG** passphrase encryption uses AES-256 and iterated, salted SHA-512
  S2K with a count of 65011712. For public keys the provider must support
  `--require-pqc-encryption`.
- **OpenSSL CMS** creates AES-256-GCM envelopes. Certificate encryption
  requires OpenSSL 3.6 or later with ML-KEM-768 or ML-KEM-1024 support.
  Test the selected executable and matching library together.

## Commands

```text
lurker encrypt --type age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT
lurker decrypt --type age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT
lurker keys --type gnupg
```

The backend and both paths are required for encryption and decryption.
`--passphrase` takes no value. The CLI prompts for a nonempty passphrase
without NUL, CR or LF. Encryption requires a matching confirmation.
`--public-key` is repeatable and applies only to encryption. `--private-key`
and `--certificate` apply only to decryption.

## Credentials

| Backend | Encryption | Decryption |
| --- | --- | --- |
| age | Either `--passphrase` or one or more `--public-key FILE` recipients. Each file can contain multiple recipient lines. | Either `--passphrase` or `--private-key FILE` for an identity. |
| GnuPG | A shared passphrase, one or more `--public-key RECIPIENT` values, or both. A recipient is a full key fingerprint or a public key file. | GnuPG selects a matching private key through the user's keyring and agent. A shared passphrase can also decrypt a message that has a symmetric recipient. |
| OpenSSL CMS | Any nonempty combination of `--passphrase`, `--key-file FILE` and one or more `--public-key FILE` X.509 certificates. | Exactly one of `--passphrase`, `--key-file FILE` or `--private-key FILE`. Only the private-key option accepts an optional matching `--certificate FILE`. |

The meaning of `--key-file` depends on the backend. GnuPG reads the first
line as the shared passphrase and rejects an empty line or NUL. It rejects
the combination with `--passphrase`. CMS reads a shared AES key as 32 raw
bytes or 64 hexadecimal digits. The hexadecimal form accepts one trailing
LF or CRLF. age has no shared key file option.

## Backend behavior

- [age](../../../lurker/crates/lurker-core/src/file_crypto/age_backend.rs) streams data
  through the embedded Rust library. New recipient encryption accepts native
  and tagged post-quantum recipients. Decryption also accepts compatible
  legacy and SSH identities. Protected identities can prompt for a passphrase.
  The external `age` executable is unnecessary.
- [GnuPG](../../../lurker/crates/lurker-core/src/file_crypto/gpg.rs) uses the installed
  `gpg`. The read-only key list shows encryption-capable keys and full
  fingerprints. Public-key encryption requires a recipient compatible
  with `--require-pqc-encryption`. Recipient files go directly to
  `--recipient-file` without import. Automatic key retrieval, implicit
  recipients from `gpg.conf` and output compression are disabled.
  GnuPG receives shared passphrases through a pipe.
- [OpenSSL CMS](../../../lurker/crates/lurker-core/src/file_crypto/cms.rs) uses
  [libcrypto](../../../lurker/crates/lurker-core/src/file_crypto/cms/library.rs) for
  encryption and shared-credential decryption. The AES-256-GCM
  `AuthEnvelopedData` envelope has independent recipient entries. Password
  recipients use 1,400,000 PBKDF2 iterations. Certificate encryption accepts
  ML-KEM-768 and ML-KEM-1024. Private-key decryption uses the OpenSSL CLI,
  which can prompt for a protected key through its terminal.

Post-quantum recipient support is optional for vault builds and use.
It remains mandatory for new public-key file encryption. If the selected
backend lacks that support, reject the request without dropping recipients
or switching to classical keys or passphrase-only encryption. Check shared
credentials and decryption independently. Missing GnuPG or OpenSSL does
not prevent an age operation. Shared secrets stay out of command arguments,
environment variables and logs.

## Output and failure behavior

The core validates the request and checks the destination before it prompts
for a shared passphrase. It rejects a destination with the same device and
inode as the input, including a hard link. By default publication fails if
the destination exists. `-F` or `--force` allows replacement of a different
regular file. It does not authorize replacing a symbolic link or directory.

The backend writes to a private temporary file in the destination directory.
After success the core synchronizes that file, checks the destination again
and publishes the result. A backend error discards the staged output.
The input and any pre-existing destination remain intact.

The [host requirements](../../ENVIRONMENT_SETUP/FILE_TOOLS.md)
and [file cases](../../TEST_SUITES/FILE_CRYPTO.md) cover external tools,
interoperability, credential refusal and output preservation.
