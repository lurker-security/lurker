# Lurker CLI action proposal

[Main actions](#main-actions) · [Main methods](#main-actions-by-method) · [Additional actions](#additional-actions) · [Additional methods](#additional-actions-by-method)

**✓** means at least one method applies. **—** means none. Value estimates user benefit. Method coverage is proposed and depends on the host and tool version.

The [detailed comparison](usage.html) calls the two recovery actions `headerBackup` and `headerRestore`. Here, `metadataBackup` and `metadataRestore` also cover external configuration files.

## Main actions

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `listMethods` | ✓ | ✓ | ✓ | High | Show available methods, actions and requirements. |
| `create` | ✓ | ✓ | — | Critical | Initialize encrypted storage. |
| `open` | ✓ | — | — | High | Unlock a vault without mounting it. |
| `close` | ✓ | — | — | Critical | Unmount if needed and release the unlocked vault. |
| `mount` | ✓ | ✓ | — | Critical | Unlock storage and expose a plaintext view. |
| `unmount` | ✓ | ✓ | — | Critical | Remove the plaintext view and close storage. |
| `encrypt` | — | — | ✓ | Critical | Write an encrypted file. |
| `decrypt` | — | — | ✓ | Critical | Recover a plaintext file. |
| `list` | ✓ | ✓ | — | High | List active sessions. |
| `status` | ✓ | ✓ | — | High | Show one session’s state and mountpoint. |
| `dump` | ✓ | ✓ | ✓ | High | Read available metadata, slots or recipient hints. |
| `check` | ✓ | ✓ | ✓ | High | Check content integrity or a stored image checksum. |
| `generateKeyFile` | ✓ | ✓ | ✓ | High | Create a random binary credential. |
| `addKey` | ✓ | — | — | High | Enroll an independent credential in a free slot. |
| `removeKey` | ✓ | — | — | High | Remove a slot after verifying another usable slot. |
| `changeKey` | ✓ | ✓ | — | High | Replace a credential while retaining the data key. |
| `testKey` | ✓ | ✓ | — | High | Test a credential without opening a session. |
| `metadataBackup` | ✓ | ✓ | — | Critical | Save recovery metadata separately from the data. |
| `metadataRestore` | ✓ | ✓ | — | Critical | Restore recovery metadata to closed storage. |
| `generateKey` | — | — | ✓ | High | Generate an asymmetric recipient key pair. |
| `listKeys` | — | — | ✓ | High | List local public encryption keys. |
| `exportRecipient` | — | — | ✓ | High | Export a public recipient, key or certificate. |
| `setRecipients` | — | — | ✓ | High | Write a new encrypted copy for a replacement recipient set. |
| `sign` | — | — | ✓ | High | Create a detached signature. |
| `verify` | — | — | ✓ | High | Verify a signature against the expected signer. |
| `sessionClose` | ✓ | ✓ | — | High | Close a managed session at shutdown. |

### Main actions by method

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `listMethods` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, OpenSSL CMS |
| `create` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `open` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `close` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `mount` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `unmount` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `encrypt` | — | — | age, GnuPG, OpenSSL CMS |
| `decrypt` | — | — | age, GnuPG, OpenSSL CMS |
| `list` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `status` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `dump` | LUKS1/2, VeraCrypt (active or tcplay), Apple image, APFS, GELI, CGD (parameters) | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, OpenSSL CMS |
| `check` | Apple image (checksum) | gocryptfs | age, GnuPG, OpenSSL CMS |
| `generateKeyFile` | LUKS1/2, VeraCrypt, GELI | PEFS | OpenSSL CMS |
| `addKey` | LUKS1/2, GELI | — | — |
| `removeKey` | LUKS1/2, GELI | — | — |
| `changeKey` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, Cryptomator¹ | — |
| `testKey` | LUKS1/2, VeraCrypt (tcplay), APFS, GELI | PEFS | — |
| `metadataBackup` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRestore` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `generateKey` | — | — | age, GnuPG, OpenSSL CMS |
| `listKeys` | — | — | GnuPG |
| `exportRecipient` | — | — | age, GnuPG, OpenSSL CMS |
| `setRecipients` | — | — | age, GnuPG, OpenSSL CMS |
| `sign` | — | — | GnuPG, OpenSSL CMS |
| `verify` | — | — | GnuPG, OpenSSL CMS |
| `sessionClose` | LUKS1/2, VeraCrypt, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |

LUKS1/2 covers both versions. Apple image means an encrypted Apple disk image. CRYPTO and RAID1C are OpenBSD softraid profiles. `sessionClose` targets Linux and BSD.

¹ Cryptomator needs library or desktop integration for these operations. Metadata backups exclude file contents. A RAID1C descriptor records member identity only.

## Additional actions

`checkBackup` and `checkRecipient` can run as part of backup and encryption. High-value operations here serve narrower workflows.

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `generatePassphrase` | ✓ | ✓ | ✓ | Medium | Generate a random text password. |
| `checkBackup` | ✓ | ✓ | — | Medium | Check a backup without restoring it. |
| `checkRecipient` | — | — | ✓ | Medium | Check recipient compatibility before encryption. |
| `upgradeKey` | ✓ | — | — | High | Upgrade key derivation while retaining the password. |
| `suspend` | ✓ | — | — | Medium | Block storage I/O and evict active encryption keys. |
| `resume` | ✓ | — | — | Medium | Reauthenticate and resume suspended storage. |
| `resize` | ✓ | — | — | High | Change capacity on supported storage layers. |
| `compact` | ✓ | — | — | Medium | Reclaim unused space in a sparse image. |
| `convert` | ✓ | — | — | Medium | Convert a LUKS version or Apple image format. |
| `reencrypt` | ✓ | — | ✓ | High | Rewrite data under a new key or cipher. |
| `migrate` | ✓ | ✓ | — | High | Copy and verify a tree in a new encrypted destination. |
| `upgrade` | — | ✓ | — | Medium | Upgrade a directory’s encryption format. |
| `repair` | ✓ | — | — | High | Repair supported encryption metadata damage. |
| `replaceMember` | ✓ | — | — | High | Replace a failed mirror member and start rebuilding. |
| `enableEncryption` | ✓ | — | — | High | Encrypt existing storage in place. |
| `disableEncryption` | ✓ | — | — | High | Permanently remove encryption from existing storage. |
| `importKey` | — | — | ✓ | Medium | Import a public key into the local keyring. |
| `protectKey` | — | — | ✓ | Medium | Change how a private identity is protected. |
| `checkKey` | — | — | ✓ | Medium | Check a private identity against its public material. |
| `exportRecoveryKey` | — | ✓ | — | High | Export a vault recovery secret. |
| `resetPassword` | — | ✓ | — | High | Set a new password using independent recovery material. |
| `addRecipient` | — | — | ✓ | Medium | Add a recipient while retaining the content key. |
| `translatePath` | — | ✓ | — | Low | Translate between plaintext and encrypted paths. |
| `setLabel` | ✓ | — | — | Low | Change the stored volume label. |
| `benchmark` | ✓ | ✓ | — | Low | Measure cipher or key derivation performance. |
| `selfTest` | ✓ | — | — | Low | Run the provider’s internal cryptographic tests. |

### Additional actions by method

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `generatePassphrase` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, OpenSSL CMS |
| `checkBackup` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `checkRecipient` | — | — | age, GnuPG, OpenSSL CMS |
| `upgradeKey` | LUKS2 | — | — |
| `suspend` | LUKS1/2, GELI | — | — |
| `resume` | LUKS1/2, GELI | — | — |
| `resize` | LUKS1/2, Apple image, GELI | — | — |
| `compact` | Apple sparse image | — | — |
| `convert` | LUKS1/2, Apple image | — | — |
| `reencrypt` | LUKS1/2 | — | age, GnuPG, OpenSSL CMS |
| `migrate` | LUKS1/2, VeraCrypt, Apple image, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `upgrade` | — | CryFS, Cryptomator¹ | — |
| `repair` | LUKS1/2 | — | — |
| `replaceMember` | RAID1C | — | — |
| `enableEncryption` | LUKS2, APFS | — | — |
| `disableEncryption` | LUKS2, APFS | — | — |
| `importKey` | — | — | GnuPG |
| `protectKey` | — | — | age, GnuPG, OpenSSL CMS |
| `checkKey` | — | — | age, GnuPG, OpenSSL CMS |
| `exportRecoveryKey` | — | Cryptomator¹ | — |
| `resetPassword` | — | gocryptfs, Cryptomator¹ | — |
| `addRecipient` | — | — | GnuPG |
| `translatePath` | — | gocryptfs | — |
| `setLabel` | LUKS2 | — | — |
| `benchmark` | LUKS1/2 | gocryptfs | — |
| `selfTest` | VeraCrypt | — | — |

`setRecipients` uses a fresh content key. Existing copies retain their original access. Restrict `addRecipient` to public-key-only messages because GnuPG’s `--add-recipients` drops passphrase access.
