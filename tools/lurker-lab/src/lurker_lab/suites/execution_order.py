"""Schedule native cases in a stable order that respects case dependencies."""

from collections import defaultdict
from heapq import heapify, heappop, heappush


PHASES = {name: index for index, name in enumerate(("source", "build", "install", "exercise", "finalize"))}
REBOOT_OPERATIONS = {"freebsd-geli-reboot", "linux-storage-reboot", "linux-directory-reboot",
                     "netbsd-storage-reboot", "netbsd-directory-reboot", "openbsd-storage-reboot",
                     "openbsd-directory-reboot", "openbsd-raid1c-reboot",
                     "dragonfly-storage-reboot", "dragonfly-directory-reboot", "dragonfly-combined-reboot",
                     "freebsd-directory-reboot", "bsd-veracrypt-reboot"}


def execution_order(rows, recipes):
    """Place each prerequisite before its dependent on the same native host."""
    cases = {row["key"]: row for row in rows}
    phases = {key: PHASES[recipes[row["recipe_sha256"]]["phase"]] for key, row in cases.items()}
    remaining = {}
    dependents = defaultdict(list)
    for key, row in cases.items():
        remaining[key] = len(row["requires"])
        for required in row["requires"]:
            if required not in phases or phases[required] > phases[key]:
                raise ValueError("case prerequisite is missing on its native host or belongs to a later phase: " + key)
            dependents[required].append(key)

    def priority(key):
        return (phases[key], recipes[cases[key]["recipe_sha256"]].get("operation") in REBOOT_OPERATIONS, key)

    ready = [priority(key) for key, count in remaining.items() if count == 0]
    heapify(ready)
    ordered = []
    while ready:
        _, _, key = heappop(ready)
        ordered.append(cases[key])
        for dependent in dependents[key]:
            remaining[dependent] -= 1
            if remaining[dependent] == 0:
                heappush(ready, priority(dependent))
    if len(ordered) != len(cases):
        raise ValueError("native execution dependencies contain a cycle")
    return ordered
