"""Match an operation to its independent host permissions."""

from .execution_order import REBOOT_OPERATIONS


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


def require_power_target(host):
    if host.id == "macos" or host.allow_hardware_stress_tests is not True:
        raise ValueError("power loss requires allow_hardware_stress_tests on a disposable Linux or BSD target")
