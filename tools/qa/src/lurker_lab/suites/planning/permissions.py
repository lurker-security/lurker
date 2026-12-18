"""Match an operation to its independent host permissions."""

from lurker_lab.common.recipes.release_profile import LINUX
from .execution_order import REBOOT_OPERATIONS


# Preserve historical recipes for offline reports. These drivers require
# experimental implementations or development kernels on the indicated hosts.
INACTIVE_FILESYSTEMS = {
    "linux": {"apfs", "hammer2", "ufs1", "ufs2"},
    "freebsd": {"hammer2", "apfs"},
    "netbsd": {"ext4"},
    "macos": {"ext4", "ufs2"},
    "openbsd": {"apfs", "xfs"},
    "dragonflybsd": {"ext4", "ntfs", "exfat"},
}


def inactive_filesystem(recipe):
    # The negative Linux cases prove that an inactive driver is refused.
    if recipe["operation"] == "linux-create-policy":
        return None
    key = recipe.get("key")
    if not key:
        return None
    host, _, _, fs, *_ = key.split("/")
    family = "linux" if host in LINUX else host
    if fs in INACTIVE_FILESYSTEMS.get(family, ()):
        return f"a stable {fs} driver on {host} (experimental path inactive)"
    return None


def required_permissions(recipe):
    operation = recipe["operation"]
    if operation in REBOOT_OPERATIONS or operation == "guest-reboot-policy":
        yield "allow_reboot"
    if operation == "power-loss" or recipe.get("parameters", {}).get("hardware_stress"):
        yield "allow_hardware_stress_tests"
    if recipe.get("fixture") == "physical-sample":
        yield "allow_physical_device_tests"


def has_assigned_disk(name, host):
    return any(device["kind"] == "guest-disk" or (
        name in {"freebsd", "netbsd"} and device["kind"] == "physical-sample"
        and host.get("allow_physical_device_tests") is True
    ) for device in host.get("devices", ()))


def missing_permission(recipe, host):
    """Return the explicit opt-in or fixture assignment needed before dispatch."""
    if inactive := inactive_filesystem(recipe):
        return inactive
    for flag in required_permissions(recipe):
        if host.get(flag) is not True:
            return flag + " = true"
    name = recipe["host"]
    if (name.endswith("bsd") and recipe["fixture"].startswith("assigned-")
            and recipe["parameters"].get("native_virtual_disk") is not True
            and "devices" in host and not has_assigned_disk(name, host)):
        return "an assigned disposable disk"
    return None


def require_power_target(host):
    if host.id == "macos" or host.allow_hardware_stress_tests is not True:
        raise ValueError("power loss requires allow_hardware_stress_tests on a disposable Linux or BSD target")
