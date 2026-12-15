"""Freeze the NetBSD N01 missing-sidecar refusal and restoration sequence."""

from lurker_lab.suites.planning.catalog import assertion
from lurker_lab.suites.storage.storage_recipe import storage_smoke_recipe


SIDECAR_CHECKS = (
    "missing-sidecar-installed-source", "missing-sidecar-rejected",
    "missing-sidecar-diagnostic", "missing-sidecar-native-clean", "original-cgd-files-restored",
)


def netbsd_recovery_recipe(host):
    if host != "netbsd":
        raise ValueError("The CGD recovery sidecar case requires NetBSD")
    recipe = storage_smoke_recipe(host, "S03")
    recipe.update(id="N01", key=recipe["key"].replace("/S03/", "/N01/", 1), suite="platform")
    steps = recipe["assertions"]
    index = next(index for index, step in enumerate(steps) if step["id"] == "open-append-installed-source-match")
    steps[index:index] = [assertion(name) for name in SIDECAR_CHECKS]
    recipe["parameters"]["private_diagnostics"] = {
        "missing-sidecar": {"cgd-parameters-missing": "Failed to open CGD parameters"},
    }
    return recipe
