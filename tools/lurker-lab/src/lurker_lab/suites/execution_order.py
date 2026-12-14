"""Schedule native cases in a stable order that respects case dependencies."""

from collections import defaultdict
from heapq import heapify, heappop, heappush

from .schema import case_key


PHASES = {name: index for index, name in enumerate((
    "source", "build", "install", "exercise", "negative", "recovery", "reboot", "finalize",
))}
NEGATIVE_CASES = {
    "S07", "E09", "E10", "E11", "V04", "V05", "V06", "V07", "V08",
    "R04", "R07", "R08", "L08", "F05", "N03", "N05", "O03", "O05", "Y05", "M06",
}
REBOOT_OPERATIONS = {"freebsd-geli-reboot", "linux-storage-reboot", "linux-directory-reboot",
                     "netbsd-storage-reboot", "netbsd-directory-reboot", "openbsd-storage-reboot",
                     "openbsd-directory-reboot", "openbsd-raid1c-reboot",
                     "dragonfly-storage-reboot", "dragonfly-directory-reboot", "dragonfly-combined-reboot",
                     "freebsd-directory-reboot", "bsd-veracrypt-reboot"}


def _execution_phase(row, recipe):
    # Keep feature cases with embedded controls together. Some operations
    # serve several IDs, and a single ID can include both kinds of fixture.
    if recipe["phase"] != "exercise":
        return PHASES[recipe["phase"]]
    identifier = row.get("id", recipe.get("id"))
    variant = row["key"].rsplit("/", 1)[-1]
    if identifier in {"V10", "F06", "N06", "Y07"} or recipe.get("operation") in REBOOT_OPERATIONS:
        return PHASES["reboot"]
    if identifier in {"R03", "N01", "O02"} or (identifier == "Y06" and variant in {"worker-loss", "monitor-loss"}):
        return PHASES["recovery"]
    if (variant == "negative-policy-blocked" or (identifier in NEGATIVE_CASES and variant != "happy-only")
            or (identifier in {"M02", "M04"} and recipe["parameters"]["negative"])):
        return PHASES["negative"]
    return PHASES["exercise"]


def with_file_prerequisite(row, *, legacy_keys=None):
    """Resolve paired storage dependencies before selection and execution."""
    if row.get("id") not in {"V01", "V02", "F02", "Y02"}:
        return row
    parts = case_key(row["key"])
    if parts[5] not in {"device", "device-backed-dir"}:
        return row
    parts[5] = "file" if parts[5] == "device" else "file-backed-dir"
    # The Mac uses login-user images but mixed privilege for virtual GPT.
    if parts[0] == "macos":
        parts[6] = "login-user"
    file_key = "/".join(parts)
    # Historical combined pilots sometimes selected only the device.
    # Never infer a case outside such a frozen selection.
    if legacy_keys is not None and file_key not in legacy_keys:
        return row
    if file_key in row["requires"]:
        return row
    return row | {"requires": [*row["requires"], file_key]}


def execution_order(rows, recipes):
    """Place each prerequisite before its dependent on the same native host."""
    cases = {}
    phases = {}
    for row in rows:
        key = row["key"]
        if key in cases:
            raise ValueError("duplicate native case key: " + key)
        cases[key] = row
        phases[key] = _execution_phase(row, recipes[row["recipe_sha256"]])
    remaining = {}
    dependents = defaultdict(list)
    legacy_keys = cases.keys() if PHASES["build"] in phases.values() else None
    for key, original in cases.items():
        row = with_file_prerequisite(original, legacy_keys=legacy_keys)
        cases[key] = row
        remaining[key] = len(row["requires"])
        for required in row["requires"]:
            if required not in phases or phases[required] > phases[key]:
                raise ValueError("case prerequisite is missing on its native host or belongs to a later phase: " + key)
            dependents[required].append(key)

    ready = [(phases[key], key) for key, count in remaining.items() if count == 0]
    heapify(ready)
    ordered = []
    while ready:
        _, key = heappop(ready)
        ordered.append(cases[key])
        for dependent in dependents[key]:
            remaining[dependent] -= 1
            if remaining[dependent] == 0:
                heappush(ready, (phases[dependent], dependent))
    if len(ordered) != len(cases):
        raise ValueError("native execution dependencies contain a cycle")
    return ordered
