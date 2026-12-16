# Optional FreeBSD shutdown service

The FreeBSD package supplies the [administrator guide](../../../../lurker/native/freebsd/README.md)
and [service script](../../../../lurker/native/freebsd/lurker_shutdown) in
`share/lurker/host-setup/freebsd/`. Both files have mode `0644`.
Package installation leaves the service disabled. The administrator selects
the mountpoints, installs the service and enables it separately.

The service reads an ordered list of account names and absolute mountpoints
from a root-owned file. It validates the complete list before it acts.
Each close uses the normal Lurker identity checks. A busy or unconfirmed
close stops the list. The service never forces an unmount or prevents the
operating system from continuing shutdown.

The host must have sufficient memory for the selected mounts. The shutdown
timeout must cover the measured close time and the other system services.
FUSE permissions and the [filesystem guardian](lkl/README.md) are separate
host prerequisites.
