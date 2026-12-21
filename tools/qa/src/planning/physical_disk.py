"""Keep disk and partition procedures outside installed file tests."""

# A site permission cannot enable this module.
ENABLED = False
SUITES = frozenset({
    "freebsd-device-storage", "openbsd-device-storage", "netbsd-wedge",
    "dragonfly-device", "dragonfly-disk-metadata",
})


def contains(recipe):
    source = recipe["key"].split("/")[5]
    fixture = recipe["fixture"]
    options = recipe["parameters"]
    return (source in {"device", "device-backed-dir", "physical-sample"}
            or fixture.startswith("assigned-") or fixture in {"physical-sample", "private-virtual-gpt-partition"}
            or options.get("assigned_partition") is True or options.get("native_virtual_disk") is True)
