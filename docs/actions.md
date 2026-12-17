# Lurker CLI actions

The [CLI action reference](usage.md#cli-action-reference) defines 39 public actions across vaults, directories and files.

## Main actions

| Group | Actions |
| --- | --- |
| Core | `create`, `open`, `close`, `mount`, `unmount`, `encrypt`, `decrypt`, `suspend`, `resume`, `resize`, `convert` |
| Encryption | `enableEncryption`, `disableEncryption`, `replaceEncryption`, `migrateEncryption` |
| Sessions | `sessionList`, `sessionStatus`, `sessionClose` |
| Keys | `addKey`, `removeKey`, `changeKey`, `testKey` |
| Generation | `generatePassphrase`, `generateKeyFile`, `generateKeyPair` |
| Metadata | `metadataDump`, `metadataBackup`, `metadataRestore`, `metadataRepair` |
| Recipients | `recipientList`, `recipientExport`, `recipientSet` |
| Signatures | `signatureCreate`, `signatureVerify` |
| Methods | `methodList`, `methodBenchmark` |
| Validation | `check` |

[37 actions and their purpose](usage.md#1-main-actions) · [Coverage by encryption method](usage.md#2-main-actions-by-encryption-method)

## Additional actions

[2 actions and their purpose](usage.md#3-additional-actions) · [Coverage by encryption method](usage.md#4-additional-actions-by-encryption-method)

## Removed actions

[Six replacements and seven exclusions](usage.md#5-removed-actions)

## Command reference

[Installed CLI examples](usage.md#cli) · [Native command comparison](usage.html#disk)
