# Stock host setup acceptance

Keep each stock image receipt and the full tool output in the lab records. The digest column identifies the start of the image digest. Use the full digest in the recorded fixture when you verify an image.

## Initial setup

| Host | Stock image digest | First Apply | Repeat Apply | Verify |
| --- | --- | --- | --- | --- |
| NetBSD 11.1 amd64 | SHA-512 `7a65863f0d14cfcc` | `20261207T193619Z-aad48b1a` | `20261207T194445Z-25b34311` | `20261207T194733Z-997ff379` |
| OpenBSD 8.0 amd64 | SHA-256 `bc85d747c6ee4354` | `20261207T205620Z-4ef5c103` | `20261207T205736Z-e44465f3` | `20261207T205856Z-36c13094` |

NetBSD started without Git and Python. Native bootstrap installed both tools. Both hosts completed setup, made zero changes during repeat and Verify, and preserved their tracked local edit.

## Repeat after qualification

The tool at revision `043c2199` used the existing stock guests. Repeat Apply and Verify made zero changes on all five hosts. The receipts kept the same checkout commit, tree, dirty flag, and dependency lock for all three operations.

| Host | Stock image digest | Apply | Repeat Apply | Verify |
| --- | --- | --- | --- | --- |
| Arch Linux | SHA-256 `794eb4889b39e1f0` | `20261210T161248Z-9d633019` | `20261210T161308Z-a4cc3876` | `20261210T161327Z-ca4c8d0d` |
| Ubuntu | SHA-256 `9ef2243a4319e431` | `20261210T161248Z-04464337` | `20261210T162649Z-ab11518d` | `20261210T162705Z-955b54cb` |
| NetBSD 11.1 | SHA-512 `7a65863f0d14cfcc` | `20261210T161248Z-e5a2e596` | `20261210T161308Z-8f152dd1` | `20261210T161326Z-0ab21f78` |
| OpenBSD 8.0 | SHA-256 `bc85d747c6ee4354` | `20261210T161248Z-3c9b8ea6` | `20261210T161317Z-3c84c43c` | `20261210T161335Z-11510c58` |
| FreeBSD 15.1-RELEASE-p8 | SHA-256 `a5289152ea5b9145` | `20261210T161248Z-e86ec775` | `20261210T161316Z-1b60c814` | `20261210T161334Z-0c4f93da` |

Arch Linux reported three unavailable capabilities. They were the HAMMER2 and ZFS kernel modules and GnuPG post-quantum support. Its installed package passed the 17-case [Arch Linux pilot](../TEST_SUITES/COMPLETION_CHECKLIST.md) with product `37e41152` in round `pilot-20261210T140039Z-1f26a517`.

Ubuntu Apply installed one rebuilt Linux filesystem helper. Repeat Apply and Verify used the same dependency lock and reported the same two unavailable capabilities, the HAMMER2 kernel module and GnuPG post-quantum support. The stock Ubuntu package passed with product `1eed894b` in round `pilot-20261210T131523Z-9e2bfce4`.

NetBSD and FreeBSD reported ready. NetBSD passed the package cycle with product `29af1edf` in round `pilot-20261210T094303Z-9b12be25`. FreeBSD passed the package cycle with product `ff6bfb9f` in round `pilot-20261210T145126Z-8385d079`. The FreeBSD repeat also verified the setup after the V10 reboot.

OpenBSD reported ready. The package cycle stays open because the native packaging check rejected a VeraCrypt runtime dependency. See the [OpenBSD results in the completion checklist](../TEST_SUITES/COMPLETION_CHECKLIST.md).
