"""Use the same installed product boundary for selection and dispatch."""

from . import experimental_filesystems, physical_disk


DISABLED_SUITES = physical_disk.SUITES | experimental_filesystems.SUITES | {"dragonfly-abi"}
RETIRED = {"B01", "B02", "B03", "B04", "R05", "Y03", "Y05", "L04", "Y01"}


def exclusion(recipe):
    host, identifier, backend, filesystem, *_ = recipe["key"].split("/")
    if not physical_disk.ENABLED and physical_disk.contains(recipe):
        return "physical disk tests are disabled"
    if not experimental_filesystems.ENABLED and experimental_filesystems.contains(recipe):
        return "experimental filesystem tests are disabled"
    if identifier in RETIRED or (identifier == "F01" and filesystem == "ufs2"):
        return "retired procedure"
    if host == "dragonflybsd" and backend in {"cryfs", "cryptomator", "gocryptfs"}:
        return "DragonFly BSD has no directory encryption method"
    return None


def require_product_scope(recipe):
    reason = exclusion(recipe)
    if reason:
        raise ValueError(f"{recipe['key']} is unavailable. {reason}")
