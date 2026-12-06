# OS test scripts

The paths in this specification belong to the future test runner.
The coordinator dispatches the worker to the frozen suite checkout on each host.

```text
python scripts/test-round/worker.py --plan ROUND_JSON --host HOST_ID --result-dir RESULT_DIR
```

The worker accepts a plan stored on that host. It writes the launch token and worker identity before starting a phase.
Return 0 for a terminal passing host, 1 for failure and 2 for incomplete execution.
SSH disconnection has no worker exit status. Read the host receipt after reconnect.
Use the recipe Python after bootstrap. Run preflight with the initial POSIX shell.

| Adapter under `scripts/test-round/os/` | Host IDs | Required native observations |
| --- | --- | --- |
| `linux.py` | archlinux, debian, ubuntu, fedora, opensuse, gentoo | Kernel boot ID, mountinfo, loop backing identity, mapper UUID, mount flags, kernel/module cohort and real payload UID |
| `macos.py` | macos | Disk image attachment, diskutil plist, APFS volume and partition UUIDs, local FUSE driver, guardian completion and graphical session identity |
| `freebsd.py` | freebsd | GEOM tree, md unit, GELI provider, native FSID, guardian release and partition geometry |
| `netbsd.py` | netbsd | vnd unit, CGD mapping, GPT wedge UUID, parameter sidecar, WAPBL, native mount and pool export |
| `openbsd.py` | openbsd | vnode disk, disklabel, bioctl array, member status, selected extent and inner mount flags |
| `dragonflybsd.py` | dragonflybsd | vnode, native mapper, HAMMER2 label, FUSE FSID, engine UID, worker identity and terminal native close result |

Each adapter supplies preflight, setup, build, install, fixture, observe, close and inventory operations.
Use shared test steps for CLI, helper, UI, payload, comparison and HTML output.
The Linux adapter selects one package profile by the frozen distribution ID.
Each adapter emits the same evidence records. A host can render its report from local files after SSH loss.

## Reference CLI sequence

Run this example on Linux with the installed privileged CLI and its approved sudo route.
Use an owned empty directory, private mountpoint and enough space for a 1 GiB file.
The worker supplies each password prompt through its private terminal adapter.

```text
lurker create --type luks --filesystem ext4 CASE/vault.img 1
lurker mount --type luks CASE/vault.img CASE/mnt
python scripts/test-mounted-payload.py write CASE/mnt FIXTURES --third-paper transformer.pdf
lurker unmount CASE/mnt
lurker mount CASE/vault.img CASE/mnt
python scripts/test-mounted-payload.py append CASE/mnt FIXTURES --third-paper transformer.pdf
lurker unmount CASE/mnt
lurker mount CASE/vault.img CASE/mnt
python scripts/test-mounted-payload.py verify CASE/mnt FIXTURES --third-paper transformer.pdf
lurker unmount CASE/mnt
```

Replace CASE and FIXTURES with verified absolute paths as individual arguments.
Run each payload command as the login user. Insert the mount, namespace and cleanup assertions from STORAGE.md.
Use the OS profile to select supported CLI types, device topology and filesystem sizes.
Use the helper JSON or real desktop controls for their assigned cases. Never emulate those cases with the CLI.
Write redacted logs and a case receipt on the host before returning its status.
