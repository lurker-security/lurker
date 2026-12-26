"""Match an operation to its independent host permissions."""


def required_permissions(recipe):
    if recipe.get("parameters", {}).get("hardware_stress"):
        yield "allow_hardware_stress_tests"


def missing_permission(recipe, host):
    """Return the explicit opt-in needed before dispatch."""
    for flag in required_permissions(recipe):
        if host.get(flag) is not True:
            return flag + " = true"
    return None
