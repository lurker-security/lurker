"""Read macOS approvals and native prerequisites without changing the machine."""

import os
from pathlib import Path
import subprocess

from .probes import capability


def observed_command(argv):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=30)
    return result.returncode, result.stdout.strip()


def administrator_file(path):
    path = Path(path)
    if not path.is_file() or not os.access(path, os.X_OK):
        return False
    resolved = path.resolve()
    return all(item.stat().st_uid == 0 and not item.stat().st_mode & 0o022
               for item in (resolved, *resolved.parents))


def capabilities(identity):
    records = []
    status, developer = observed_command(["/usr/bin/xcode-select", "-p"])
    ready = status == 0 and Path(developer).is_dir()
    records.append(capability("macos.xcode-tools", {"selected": True}, {"exit": status, "path": developer}, ready,
                              "Install and approve the Xcode command line tools on the console."))
    for name, path in {
        "macfuse": "/Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse",
        "fuse-t": "/Library/Application Support/fuse-t/bin/go-nfsv4-1.2.9",
    }.items():
        controlled = administrator_file(path)
        records.append(capability("macos." + name + "-installation", {"administrator_controlled": True},
                                  {"path": path, "administrator_controlled": controlled}, controlled,
                                  f"Install and approve the specified {name} runtime on the console."))
    status, console = observed_command(["/usr/bin/stat", "-f", "%u", "/dev/console"])
    domain, unused = observed_command(["/bin/launchctl", "print", "gui/" + str(identity.uid)])
    ready = status == 0 and console == str(identity.uid) and domain == 0
    records.append(capability("desktop.login-session", {"uid": identity.uid, "graphical_domain": True},
                              {"console_uid": console, "graphical_domain_exit": domain}, ready,
                              "Log in to the assigned graphical account on the console."))
    return records
