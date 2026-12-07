"""Compare observed capabilities without labeling newly added checks as drift."""


def compare(previous, current):
    old = {record["id"]: record for record in previous}
    new = {record["id"]: record for record in current}
    if len(old) != len(previous) or len(new) != len(current):
        raise ValueError("setup receipt contains duplicate capability IDs")
    changed = [name for name, record in new.items() if name in old and record != old[name]]
    removed = [name for name in old if name not in new]
    return {"drift": changed + removed, "capabilities_added": [name for name in new if name not in old],
            "capabilities_removed": removed}
