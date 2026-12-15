# Lurker roadmap

The roadmap collects ideas, experiments and long-term goals in one place.
An item can be ambitious, remain open indefinitely or never ship. Inclusion
makes no release commitment and does not change current support claims.

| Topic | Status | Scope |
| --- | --- | --- |
| [DragonFly directory encryption](DRAGONFLY_DIRECTORY_ENCRYPTION/README.md) | Experimental | Preserve the withdrawn key storage, FUSE broker, Go-FUSE port, Cryptomator provider and unfinished core adapter for review. |
| [DragonFly jFUSE port](DRAGONFLY_JFUSE_PORT/README.md) | Experimental | Preserve the header port and unmounted callback checks. The experiment never entered the product. |
| [macOS and Linux interoperability](MACOS_LINUX_INTEROPERABILITY/README.md) | Deferred | Investigate gocryptfs metadata on ext4, physical VeraCrypt Btrfs and XFS volumes, macOS flush forwarding and round trips between systems. |

## Maintaining the roadmap

Keep one directory per topic and update its row here. Use **Proposed** for
an idea, **Experimental** for a prototype, **Deferred** for work set aside,
**Achieved** for a verified goal and **Abandoned** for a goal we have dropped.

Start implementation or testing only when the user requests it. Track approved
work in `DIRECTIVES/PLAN/` and document verified product behavior in
`DIRECTIVES/SPECS/`. A roadmap entry does not reopen a completed assignment.

## Experimental material

Follow the [first-release policy](../SPECS/DEVELOPMENT.md#first-release-technique-boundary).
Use proven upstream and operating system capabilities and established
integration practices. A successful local experiment alone cannot establish
the security of a design.

Keep experimental source and patches inactive as non-executable `.sample`
files. Do not import, compile, apply, install, enable, package or discover
them in product, build or test workflows. Reuse requires an explicit user
decision, separate review and qualification.
