# Native filesystems in Apple encrypted images

The CLI and helper can create Apple AES-256 encrypted UDIF containers with
ext4, NTFS or OpenZFS inside. APFS/exFAT retain the ordinary native image path.
The desktop keeps its native default filesystem; its UI does not currently
expose these explicit foreign-filesystem selections.

Apple image mounts explicitly enable stored ownership with `hdiutil -owners on`;
native encrypted APFS volumes use `diskutil mount -mountOptions owners`. This
honors caller-owned private files even with searchable mount ancestors. Opening
an existing volume preserves all ownership and modes. Files previously stored
with Darwin's UID99 ("current effective user") ownership are not converted into
caller-owned files by a mount-option change; correcting that existing metadata
requires a separate explicit owner action. Filesystems without Unix ownership,
such as exFAT, do not acquire selective file permissions from this option.

```
lurker create --type apple --filesystem ext4 vault.dmg 0.75
lurker mount --type auto vault.dmg mountpoint
lurker unmount --type apple mountpoint
```

Foreign-filesystem images require at least 384 MiB and password authentication.
The fixed AES-256 profile is unchanged. Filesystem tools and drivers are separate
host prerequisites. ZFS creation also requires the separately installed,
administrator-controlled Lurker OpenZFS creator. Existing pools use the
host tools. No user-writable helper is elevated.

See the [native filesystem prerequisites](../../../DIRECTIVES/ENVIRONMENT_SETUP/native/macos/apple-filesystems.md).

Creation reserves a private zero-only raw file, attaches that exact file as a
native virtual disk, and asks hdiutil to create an AES-256 UDRW image from it.
The temporary raw file contains no existing plaintext or credentials. After the
blank device closes, Lurker authenticates the encrypted image and formats only
its identified virtual device. This avoids relying on an unsupported
`hdiutil create -fs none` combination. No compatibility filesystem or guest
provides the final filesystem.

A private recovery record is durable before formatting, driver startup or ZFS
import can change an authenticated device. It records the crypto backend,
encrypted source inode/device, native attachment and mount identity, and any
owned driver process or ZFS pool identity. Old records without the Apple flag
retain their VeraCrypt meaning. Normal close checks these identities, unmounts
or exports the filesystem, waits for an owned driver to drain, and only then
detaches the matching hdiutil image. An uncertain teardown preserves recovery
state and storage. No credentials are written into the record.
