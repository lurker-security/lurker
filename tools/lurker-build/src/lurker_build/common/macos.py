"""Read macOS approvals and native prerequisites without changing the machine."""

import os
from pathlib import Path
import subprocess

from lurker_build.common.checks import xcode
from lurker_build.common.checks.probes import capability


# The FUSE-T installer redirects this link on upgrades.
FUSE_T_HELPER = Path("/Library/Application Support/fuse-t/bin/go-nfsv4")

DESKTOP_APPROVAL_PREFLIGHT = '''\
import ctypes as ct

accessibility = ct.CDLL('/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices')
graphics = ct.CDLL('/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics')
checks = (accessibility.AXIsProcessTrusted, graphics.CGPreflightPostEventAccess, graphics.CGPreflightListenEventAccess)
for check in checks:
    check.argtypes = []
    check.restype = ct.c_bool
print(*(int(check()) for check in checks))
'''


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


def capabilities(identity, python=None, *, desktop=True):
    records = []
    observed_xcode = xcode.inspect_local()
    records.append(capability("macos.xcode-tools", {"ready": "yes"}, observed_xcode, observed_xcode["ready"] == "yes",
                              "Complete Xcode tools installation and console approvals. "
                              "Verify the macOS SDK and clang with xcrun."))
    for name, path in {
        "macfuse": "/Library/Filesystems/macfuse.fs/Contents/Resources/mount_macfuse",
        "fuse-t": str(FUSE_T_HELPER),
    }.items():
        controlled = administrator_file(path)
        records.append(capability("macos." + name + "-installation", {"administrator_controlled": True},
                                  {"path": path, "administrator_controlled": controlled}, controlled,
                                  f"Install and approve the specified {name} runtime on the console."))
    if not desktop:
        return records
    status, console = observed_command(["/usr/bin/stat", "-f", "%u", "/dev/console"])
    domain, unused = observed_command(["/bin/launchctl", "print", "gui/" + str(identity.uid)])
    ready = status == 0 and console == str(identity.uid) and domain == 0
    accessibility = posted_input = input_monitoring = None
    if ready and python:
        try:
            exit_status, result = observed_command([python, '-I', '-S', '-B', '-c', DESKTOP_APPROVAL_PREFLIGHT])
            approvals = result.split()
            if exit_status == 0 and len(approvals) == 3 and all(value in {'0', '1'} for value in approvals):
                accessibility, posted_input, input_monitoring = (value == '1' for value in approvals)
        except (OSError, subprocess.TimeoutExpired):
            pass
    records.append(capability("desktop.login-session", {"uid": identity.uid, "graphical_domain": True},
                              {"console_uid": console, "graphical_domain_exit": domain,
                               "approval_python": python, "accessibility_approved": accessibility,
                               "posted_input_approved": posted_input, "input_monitoring_approved": input_monitoring}, ready,
                              "Log in to the assigned graphical account on the console."))
    return records
