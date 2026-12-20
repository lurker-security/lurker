# Lurker CLI actions

The [CLI action reference](usage.md#cli-action-reference) defines 30 public actions across vaults, directories and files.

## Main actions

| Group | Actions |
| --- | --- |
| Core | `create`, `open`, `close`, `mount`, `unmount`, `encrypt`, `decrypt`, `suspend`, `resume` |
| Sessions | `session` |
| Keys | `addKey`, `removeKey`, `changeKey`, `testKey` |
| Generation | `generatePassphrase`, `generateKeyFile`, `generateKeyPair` |
| Metadata | `metadataDump`, `metadataBackup`, `metadataRestore`, `metadataRepair` |
| Recipients | `recipientList`, `recipientExport`, `recipientSet` |
| Signatures | `signatureCreate`, `signatureVerify` |
| Methods | `benchmark` |
| Validation | `check` |
| Shredder | `scramble`, `shred` |

[30 actions and their purpose](usage.md#1-main-actions) · [Coverage by encryption method](usage.md#2-main-actions-by-encryption-method)

## Removed actions

[Six replacements and seven exclusions](usage.md#3-removed-actions)

## Command reference

[Installed CLI examples](usage.md#cli) · [Native command comparison](usage.html#disk)
