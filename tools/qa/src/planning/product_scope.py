"""Use the same installed product boundary for selection and dispatch."""

import tomllib

from lurker_lab.common.assets import asset_bytes
from . import experimental_filesystems, physical_disk
from .groups import SELECTIONS, case_group


MODULES = tomllib.loads(asset_bytes("_assets/test-modules.toml").decode())
if (MODULES.keys() != {"desktop", "physical_disk", "experimental_filesystems"}
        or type(MODULES["desktop"]) is not bool or MODULES["physical_disk"] is not False
        or MODULES["experimental_filesystems"] is not False):
    raise ValueError("Invalid test modules. Physical disk and experimental filesystem tests must stay disabled.")
DISABLED_SUITES = physical_disk.SUITES | experimental_filesystems.SUITES | {"dragonfly-abi"}
DISABLED_GROUPS = set() if MODULES["desktop"] else {g for g in SELECTIONS if g.startswith("desktop")} | {"linux-wayland"}
RETIRED = {"B01", "B02", "B03", "B04", "R05", "Y03", "Y05", "L04", "N04", "Y01"}


def exclusion(recipe, *, dispatch=False):
    host, identifier, backend, filesystem, *_ = recipe["key"].split("/")
    if dispatch and case_group(recipe["key"]) in DISABLED_GROUPS:
        return "desktop tests are disabled"
    if not MODULES["physical_disk"] and physical_disk.contains(recipe):
        return "physical disk tests are disabled"
    if not MODULES["experimental_filesystems"] and experimental_filesystems.contains(recipe):
        return "experimental filesystem tests are disabled"
    if identifier in RETIRED or (identifier == "F01" and filesystem == "ufs2"):
        return "retired procedure"
    if host == "dragonflybsd" and backend in {"cryfs", "cryptomator", "gocryptfs"}:
        return "DragonFly BSD has no directory encryption method"
    return None


def require_product_scope(recipe, *, dispatch=False):
    reason = exclusion(recipe, dispatch=dispatch)
    if reason:
        raise ValueError(f"{recipe['key']} is unavailable. {reason}")


def verify_coverage(keys, hosts):
    """Stop before dispatch if the installed product matrix is incomplete."""
    from .catalog import LINUX
    from .experimental_filesystems import methods, READ_ONLY

    folders = {"linux": {"cryfs", "cryptomator", "gocryptfs"}, "macos": {"cryfs", "cryptomator", "gocryptfs"},
               "freebsd": {"cryfs", "cryptomator", "gocryptfs", "pefs"}, "openbsd": {"cryfs"},
               "netbsd": {"cryfs"}, "dragonflybsd": set()}
    parts = [key.split("/") for key in keys]
    for host in hosts:
        rows = [row for row in parts if row[0] == host]
        expected = {(method, fs) for method, formats in methods(host).items() for fs in formats}
        actual = {(r[2], r[3]) for r in rows if r[1] == "V01" and r[5] == "file"}
        readers = {(r[0], r[2], r[3]) for r in rows if r[1] == "V03"}
        if actual != expected or readers != {r for r in READ_ONLY if r[0] == host}:
            raise ValueError(f"Stable vault coverage differs on {host}. Check {sorted(expected ^ actual)}")
        if host in LINUX:
            privileged = {(r[2], r[3]) for r in rows if r[1] == "V01" and r[5:7] == ["file", "mixed"]}
            if privileged != expected:
                raise ValueError(f"Privileged vault coverage differs on {host}. Check {sorted(privileged ^ expected)}")
            login = {(r[2], r[3]) for r in rows if r[1] == "V01" and r[6] == "login-user"}
            if login != {pair for pair in expected if pair[1] != "zfs"}:
                raise ValueError(f"Login-user vault coverage differs on {host}")
        engines = {r[2] for r in rows if r[1] == "V02" and r[5] == "file-backed-dir"}
        if engines != folders["linux" if host in LINUX else host]:
            raise ValueError(f"Directory coverage differs on {host}")
        if {r[2] for r in rows if r[1].startswith("E")} != {"age", "gnupg", "openssl"}:
            raise ValueError(f"File coverage differs on {host}")
