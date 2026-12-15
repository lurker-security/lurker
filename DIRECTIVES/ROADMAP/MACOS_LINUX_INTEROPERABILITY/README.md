# macOS and Linux interoperability

These items cover the use of the same encrypted data on macOS and Linux.
They do not authorize native testing, physical device use or changes to
current support claims. Desktop interaction is outside this scope.

| Item | Current behavior | Goal |
| --- | --- | --- |
| [gocryptfs on ext4](GOCRYPTFS_EXT4_METADATA.md) | The suite uses `noapplexattr` for fresh ext4 backing images. | Evaluate an established driver with complete native attribute handling and preserve existing vaults. |
| [Physical Btrfs and XFS](BTRFS_XFS_PHYSICAL.md) | The macOS native guardian supports writable VeraCrypt file containers. The physical route accepts exFAT. | Assess reuse of VeraCrypt's decrypted-file interface for an external GPT partition. |
| [VeraCrypt flush forwarding](VERACRYPT_MACOS_FLUSH.md) | The reviewed source registers its FUSE `fsync` callback only for Linux. The review established no runtime failure. | Verify flush forwarding, native synchronization and error propagation on macOS. |
| Round-trip interoperability | Local checks alone cannot verify portability. | Exercise the same encrypted storage on both systems, including ownership, attributes and filesystem features. |

The flush question also concerns existing VeraCrypt file containers. It should
not be treated solely as an optional physical-device feature. Investigate it
before strengthening durability claims or admitting a new physical route.

These items are outside the active [test catalog](../../TEST_SUITES/README.md).
