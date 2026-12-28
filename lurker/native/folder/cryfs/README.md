# CryFS source policy

FreeBSD releases use unmodified CryFS 1.0.3 with an empty patch inventory. The
[folder manifest](../../../../tools/lurker-build/src/lurker_build/common/dependencies/folders.json)
pins the source, target patches and digests. Keep the upstream license and
all applied patches with the engine. Never relabel a patched source tree as
vanilla. DragonFly uses the upstream allocator and native FUSE file descriptors.
See the [host profiles](../../../../DIRECTIVES/ENVIRONMENT_SETUP/HOSTS.md)
and [platform qualifications](../../../../DIRECTIVES/TEST_SUITES/FILESYSTEMS.md).

## Open files moved between directories

The FreeBSD and NetBSD [qualification build](../../../../DIRECTIVES/BUILD_AND_PACKAGING/packaging/bsd-packaging.md#cryfs-rename-qualification)
compares the release code with the two `CryOpenFile` changes from
https://github.com/cryfs/cryfs/pull/593

An application can keep a file open during a move. CryFS looks up its
timestamps in the original parent. Lurker cannot update that handle inside
the running engine. The candidate reloads the parent on the next access.
Until then, the old directory can stay pinned and block removal.

The test patch includes the removal check from
https://github.com/cryfs/cryfs/commit/ba1ab2ebada7be7a1cb4ea557ebca513768e0797
and two Lurker controls for closing and reopening. We omit the follow-up's
engine changes. Releasing every parent between operations can make a new
directory entry reach storage before the new file header. Correcting that
would change write ordering for files, directories and symlinks, as in
https://github.com/cryfs/cryfs/commit/ca17f3bfd720feace08fbd16f093ef94fa2569fb

Keep both qualification patches out of releases. Recheck the same controls
on each engine update, including removal before any further file access.
