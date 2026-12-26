# OS test scripts

The coordinator starts the [host worker](../../tools/qa/src/worker.py)
from the verified tool ZIP. Each host uses the plan and inventory for
the round. The worker writes its facts and report bundle under
`result_root/ROUND_ID/HOST_ID`. Use the [collection command](ROUND.md)
to check a job after an SSH disconnection. Keep its launch claim.

Use the verified worker interpreter (Python 3.11 or later). Check the native tools required by each selected case.

| OS family | Host IDs | Required native observations |
| --- | --- | --- |
| Linux | archlinux, debian, ubuntu, fedora, opensuse, gentoo | Kernel boot ID, mountinfo, loop backing identity, mapper UUID, mount flags and real payload UID |
| macOS | macos | Disk image attachment, diskutil plist, APFS volume UUID, local FUSE driver and guardian completion |
| FreeBSD | freebsd | GEOM tree, md unit, GELI provider, native FSID, guardian release and image size |
| NetBSD | netbsd | vnd unit, CGD mapping, parameter sidecar, WAPBL, native mount and pool export |
| OpenBSD | openbsd | vnode disk, disklabel, bioctl array, member status, selected extent and inner mount flags |
| DragonFly BSD | dragonflybsd | vnode, native mapper, HAMMER2 label, FUSE FSID, engine UID, worker identity and terminal native close result |

The [operation registry](../../tools/qa/src/operations.py)
selects the implementation for the assigned OS. Verify preflight, package
installation, fixture ownership, observations, close and cleanup.
Use shared test steps for CLI, payload, comparison and HTML output.
The Linux adapter selects one package profile by the frozen distribution ID.
Each adapter emits the same evidence records. A host can render its report from local files after SSH loss.

## Reference CLI sequence

Run this example on Linux with the installed privileged CLI and its approved sudo route.
Use an owned empty directory, private mountpoint and enough space for a 1 GiB file.
The worker supplies each password prompt through its private terminal adapter.

```text
lurker create --method luks2 --filesystem ext4 CASE/vault.img --size 1GiB
lurker mount --method luks2 CASE/vault.img CASE/mnt
python tools/qa/cases/test-mounted-payload.py write CASE/mnt FIXTURES --third-paper transformer.pdf
lurker close CASE/vault.img
lurker mount CASE/vault.img CASE/mnt
python tools/qa/cases/test-mounted-payload.py append CASE/mnt FIXTURES --third-paper transformer.pdf
lurker close CASE/vault.img
lurker mount CASE/vault.img CASE/mnt
python tools/qa/cases/test-mounted-payload.py verify CASE/mnt FIXTURES --third-paper transformer.pdf
lurker close CASE/vault.img
```

Replace CASE and FIXTURES with verified absolute paths as individual arguments.
Run each payload command as the login user. Insert the mount, namespace and cleanup assertions from STORAGE.md.
Use the OS profile to select supported CLI types, device topology and filesystem sizes.
Write redacted logs and a case receipt on the host before returning its status.
