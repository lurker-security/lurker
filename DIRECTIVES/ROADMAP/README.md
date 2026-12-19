# Lurker roadmap

The roadmap collects ideas and long-term goals. A topic can be ambitious
and may never ship. Inclusion makes no release commitment and does not
change current support claims.

| Topic | Scope |
| --- | --- |
| [DragonFly directory encryption](DRAGONFLY_DIRECTORY_ENCRYPTION/README.md) | Key storage, the FUSE broker, the Go-FUSE port, the Cryptomator provider and the core adapter. |
| [DragonFly jFUSE port](DRAGONFLY_JFUSE_PORT/README.md) | Native header bindings and callback checks without a mount. |
| [macOS and Linux interoperability](MACOS_LINUX_INTEROPERABILITY/README.md) | gocryptfs metadata on ext4, physical VeraCrypt Btrfs and XFS volumes, macOS flush forwarding and round trips between systems. |

## Maintaining the roadmap

Keep one directory per topic. List its name and scope here.

Start implementation or testing only when the user requests it. Track approved
work in `DIRECTIVES/PLAN/` and document verified product behavior in
`DIRECTIVES/SPECS/`. A roadmap entry does not reopen a completed assignment.

## Source and patch samples

Follow the [release policy](../SPECS/DEVELOPMENT.md#release-targets).
Use proven upstream and operating system capabilities and established
integration practices. A successful local experiment alone cannot establish
the security of a design.

Store samples and their manifests by topic in [research](../../docs/research/).
Link to them from the topic description.
Keep archived prototypes and patch samples inactive as non-executable `.sample`
files. Do not import, compile, apply, install, enable, package or discover
them in product, build or test workflows. Reuse requires an explicit user
decision, separate review and qualification. This restriction applies to
archived samples. [Experimental filesystems](../SPECS/DEVELOPMENT.md#experimental-filesystem-support)
can ship on the normal stable OS targets.
