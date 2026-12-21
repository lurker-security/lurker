# Single-file encryption

`lurker` reads one regular input file and produces one output file. The
[shared action layer](../../../lurker/crates/lurker-core/src/actions/mod.rs) calls the
[file encryption module](../../../lurker/crates/lurker-core/src/file_crypto/mod.rs)
as the invoking user. The operation does not mount a volume, start the
desktop helper or request elevation. An archive is an opaque byte stream.
The file commands do not pack, unpack or compress archives.

## Encryption profiles

The [single-file table](README.md#single-file-encryption) covers age,
GnuPG OpenPGP and OpenSSL CMS on all eleven targets. Lurker embeds age
and uses installed GnuPG and OpenSSL. The fixed profiles use upstream
formats. There is no additional Lurker-specific format or experimental
backend.

Only age requires [post-quantum recipients](POST_QUANTUM.md#recipient-requirements)
for new public-key encryption.

- **age** uses its standard payload and passphrase profiles.
- **GnuPG** uses AES-256. Passphrase encryption uses iterated, salted
  SHA-512 S2K with a count of 65011712.
- **OpenSSL CMS** creates AES-256-GCM envelopes with OpenSSL 3 or newer
  and matching libcrypto. RSA recipients use OAEP with SHA-256.

## Commands

```text
lurker encrypt --method age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT
lurker decrypt --method age|gnupg|openssl [CREDENTIALS] INPUT OUTPUT
lurker recipientList --method gnupg
```

Supply both paths and select a method for encryption. Decryption can also identify supported file headers.
`--passphrase` takes no value. The CLI prompts for a nonempty passphrase
without NUL, CR or LF. Encryption requires a matching confirmation.
Repeat `--recipient` for multiple recipients. See the [action catalog](../../../docs/actions.md) for keys, recipient management, validation and signatures.

## Credentials

| Backend | Encryption | Decryption |
| --- | --- | --- |
| age | Either `--passphrase` or one or more `--recipient FILE` recipients. Each file can contain multiple recipient lines. | Either `--passphrase` or `--private-key FILE` for an identity. |
| GnuPG | A shared passphrase, one or more `--recipient RECIPIENT` values, or both. A recipient is a full key fingerprint or a public key file. | GnuPG selects a matching private key through the user's keyring and agent. A shared passphrase can also decrypt a message that has a symmetric recipient. |
| OpenSSL CMS | Any nonempty combination of `--passphrase`, `--key-file FILE` and one or more `--recipient FILE` X.509 certificates. | Exactly one of `--passphrase`, `--key-file FILE` or `--private-key FILE`. Only the private-key option accepts an optional matching `--certificate FILE`. |

GnuPG reads the first line of `--passphrase-file` as the shared passphrase and rejects an empty line or NUL. It rejects
the combination with `--passphrase`. CMS reads a shared AES key from `--key-file` as 32 raw
bytes or 64 hexadecimal digits. The hexadecimal form accepts one trailing
LF or CRLF. age has no shared key file option.

## Backend behavior

- [age](../../../lurker/crates/lurker-core/src/file_crypto/age_backend.rs) streams data
  through the embedded Rust library. Decryption also accepts compatible
  legacy and SSH identities. Protected identities can prompt for a passphrase.
  The external `age` executable is unnecessary.
- [GnuPG](../../../lurker/crates/lurker-core/src/file_crypto/gpg.rs) uses the installed
  `gpg`. The read-only key list shows encryption-capable keys and full
  fingerprints. Recipient files go directly to
  `--recipient-file` without import. Automatic key retrieval, implicit
  recipients from `gpg.conf` and output compression are disabled.
  GnuPG receives shared passphrases through a pipe.
- [OpenSSL CMS](../../../lurker/crates/lurker-core/src/file_crypto/cms.rs) uses
  [libcrypto](../../../lurker/crates/lurker-core/src/file_crypto/cms/library.rs) for
  encryption and shared-credential decryption. The AES-256-GCM
  `AuthEnvelopedData` envelope has independent recipient entries. Password
  recipients use 1,400,000 PBKDF2 iterations. Private-key decryption uses
  the OpenSSL CLI, which can prompt for a protected key through its terminal.

Missing GnuPG or OpenSSL does not prevent an age operation. Shared secrets
stay out of command arguments, environment variables and logs.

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

## Shredder

The desktop Utilities tab's Scramble and Shredder actions and the commands
`lurker scramble FILE` and `lurker shred FILE`
run as the current user. They accept one regular file with one hard link.
They reject symbolic links, directories and devices. The core keeps the
selected file open and checks its identity, size and link count before
overwriting and before deletion.

Dropping or choosing a file only selects it. Clicking **Scramble** or
**Shred** opens one dialog with the path, byte count and a warning.
The action starts once, either immediately on **Scramble now** or
**Shred now**, or automatically after ten seconds. Cancel, Escape and
closing the window cancel the countdown. The CLI requires typing the
action name at a terminal and has no timeout.

**Scramble** overwrites the file once with OS random bytes, preserves
its length, syncs it and verifies the contents by comparing SHA-256
digests of the written and reread bytes. **Shred** then bypasses Trash
and removes the verified file through a private directory beside it.
An overwrite, sync or verification error stops deletion. A partial write
can leave the file damaged. Verification covers the current file only.
Earlier copies may survive on SSDs, in snapshots or in backups.
