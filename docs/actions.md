# Lurker CLI actions

[Main actions](#main-actions) · [Main methods](#main-actions-by-method) · [Additional actions](#additional-actions) · [Additional methods](#additional-actions-by-method)

Proposed coverage varies by host. ✓ applies to one or more methods. — means none.

`metadataBackup` and `metadataRestore` expand the [header actions](usage.html) to external configuration files.

## Main actions

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `listMethods` | ✓ | ✓ | ✓ | High | Show methods and requirements |
| `create` | ✓ | ✓ | — | Critical | Initialize encrypted storage |
| `open` | ✓ | — | — | High | Unlock without mounting |
| `close` | ✓ | — | — | Critical | Unmount if needed, then lock |
| `mount` | ✓ | ✓ | — | Critical | Expose a plaintext view |
| `unmount` | ✓ | ✓ | — | Critical | Unmount and lock |
| `encrypt` | — | — | ✓ | Critical | Encrypt a file |
| `decrypt` | — | — | ✓ | Critical | Recover a plaintext file |
| `list` | ✓ | ✓ | — | High | List active sessions |
| `status` | ✓ | ✓ | — | High | Show one session |
| `dump` | ✓ | ✓ | ✓ | High | Read metadata and keyslots |
| `check` | ✓ | ✓ | ✓ | High | Check integrity or image checksum |
| `generateKeyFile` | ✓ | ✓ | ✓ | High | Generate a binary credential |
| `addKey` | ✓ | — | — | High | Enroll a new credential |
| `removeKey` | ✓ | — | — | High | Remove a slot, preserving access |
| `changeKey` | ✓ | ✓ | — | High | Replace an unlock credential |
| `testKey` | ✓ | ✓ | — | High | Test a credential without mounting |
| `metadataBackup` | ✓ | ✓ | — | Critical | Save recovery metadata only |
| `metadataRestore` | ✓ | ✓ | — | Critical | Restore metadata to closed storage |
| `generateKey` | — | — | ✓ | High | Generate a recipient key pair |
| `listKeys` | — | — | ✓ | High | List public encryption keys |
| `exportRecipient` | — | — | ✓ | High | Export public recipient material |
| `setRecipients` | — | — | ✓ | High | Re-encrypt for selected recipients |
| `sign` | — | — | ✓ | High | Create a detached signature |
| `verify` | — | — | ✓ | High | Verify the expected signer |
| `sessionClose` | ✓ | ✓ | — | High | Close a session at shutdown |

### Main actions by method

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `listMethods` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `create` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `open` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `close` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | — | — |
| `mount` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `unmount` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `encrypt` | — | — | age, GnuPG, CMS |
| `decrypt` | — | — | age, GnuPG, CMS |
| `list` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `status` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `dump` | LUKS1/2, VeraCrypt (active or tcplay), DMG, APFS, GELI, CGD (parameters) | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `check` | DMG (checksum) | gocryptfs | age, GnuPG, CMS |
| `generateKeyFile` | LUKS1/2, VeraCrypt, GELI | PEFS | CMS |
| `addKey` | LUKS1/2, GELI | — | — |
| `removeKey` | LUKS1/2, GELI | — | — |
| `changeKey` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, Cryptomator¹ | — |
| `testKey` | LUKS1/2, VeraCrypt (tcplay), APFS, GELI | PEFS | — |
| `metadataBackup` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `metadataRestore` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `generateKey` | — | — | age, GnuPG, CMS |
| `listKeys` | — | — | GnuPG |
| `exportRecipient` | — | — | age, GnuPG, CMS |
| `setRecipients` | — | — | age, GnuPG, CMS |
| `sign` | — | — | GnuPG, CMS |
| `verify` | — | — | GnuPG, CMS |
| `sessionClose` | LUKS1/2, VeraCrypt, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |

DMG = Apple disk image · CRYPTO and RAID1C = softraid · CMS = OpenSSL CMS · ¹ Requires Cryptomator library or desktop integration.

## Additional actions

`checkBackup` and `checkRecipient` can run automatically.

| Action | Vault | Directory | File | Value | Purpose |
| --- | :---: | :---: | :---: | :---: | --- |
| `generatePassphrase` | ✓ | ✓ | ✓ | Medium | Generate a random password |
| `checkBackup` | ✓ | ✓ | — | Medium | Validate without restoring |
| `checkRecipient` | — | — | ✓ | Medium | Check recipient compatibility |
| `upgradeKey` | ✓ | — | — | High | Upgrade password derivation |
| `suspend` | ✓ | — | — | Medium | Block I/O and evict keys |
| `resume` | ✓ | — | — | Medium | Reauthenticate and resume I/O |
| `resize` | ✓ | — | — | High | Change storage capacity |
| `compact` | ✓ | — | — | Medium | Reclaim unused image space |
| `convert` | ✓ | — | — | Medium | Change format or version |
| `reencrypt` | ✓ | — | ✓ | High | Replace data key or cipher |
| `migrate` | ✓ | ✓ | — | High | Copy and verify encrypted storage |
| `upgrade` | — | ✓ | — | Medium | Upgrade the directory format |
| `repair` | ✓ | — | — | High | Repair encryption metadata |
| `replaceMember` | ✓ | — | — | High | Replace and rebuild a mirror member |
| `enableEncryption` | ✓ | — | — | High | Encrypt existing storage in place |
| `disableEncryption` | ✓ | — | — | High | Remove encryption permanently |
| `importKey` | — | — | ✓ | Medium | Import a public key |
| `protectKey` | — | — | ✓ | Medium | Change private key protection |
| `checkKey` | — | — | ✓ | Medium | Match private and public keys |
| `exportRecoveryKey` | — | ✓ | — | High | Export a recovery secret |
| `resetPassword` | — | ✓ | — | High | Reset using recovery material |
| `addRecipient` | — | — | ✓ | Medium | Add access, retain content key |
| `translatePath` | — | ✓ | — | Low | Translate encrypted and plaintext paths |
| `setLabel` | ✓ | — | — | Low | Change the volume label |
| `benchmark` | ✓ | ✓ | — | Low | Measure cipher or derivation performance |
| `selfTest` | ✓ | — | — | Low | Test provider algorithms |

### Additional actions by method

| Action | Vault | Directory | File |
| --- | --- | --- | --- |
| `generatePassphrase` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | age, GnuPG, CMS |
| `checkBackup` | LUKS1/2, VeraCrypt, GELI, CGD, RAID1C (descriptor) | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `checkRecipient` | — | — | age, GnuPG, CMS |
| `upgradeKey` | LUKS2 | — | — |
| `suspend` | LUKS1/2, GELI | — | — |
| `resume` | LUKS1/2, GELI | — | — |
| `resize` | LUKS1/2, DMG, GELI | — | — |
| `compact` | Apple sparse image | — | — |
| `convert` | LUKS1/2, DMG | — | — |
| `reencrypt` | LUKS1/2 | — | age, GnuPG, CMS |
| `migrate` | LUKS1/2, VeraCrypt, DMG, APFS, GELI, CGD, CRYPTO, RAID1C | gocryptfs, CryFS, Cryptomator, PEFS | — |
| `upgrade` | — | CryFS, Cryptomator¹ | — |
| `repair` | LUKS1/2 | — | — |
| `replaceMember` | RAID1C | — | — |
| `enableEncryption` | LUKS2, APFS | — | — |
| `disableEncryption` | LUKS2, APFS | — | — |
| `importKey` | — | — | GnuPG |
| `protectKey` | — | — | age, GnuPG, CMS |
| `checkKey` | — | — | age, GnuPG, CMS |
| `exportRecoveryKey` | — | Cryptomator¹ | — |
| `resetPassword` | — | gocryptfs, Cryptomator¹ | — |
| `addRecipient` | — | — | GnuPG |
| `translatePath` | — | gocryptfs | — |
| `setLabel` | LUKS2 | — | — |
| `benchmark` | LUKS1/2 | gocryptfs | — |
| `selfTest` | VeraCrypt | — | — |

`addRecipient` excludes mixed passphrase access. `setRecipients` leaves older copies usable.
