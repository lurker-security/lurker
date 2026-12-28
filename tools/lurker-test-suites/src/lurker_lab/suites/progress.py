"""Display a worker observation without granting credit for any result."""

from lurker_lab.common.records import atomic_json
from .schema import timestamp


def observed_progress(state, plan, host):
    value = state.get("progress")
    if state.get("status") != "running" or not isinstance(value, dict):
        return None
    keys = {row["key"] for row in plan["plan"] if row["host"] == host}
    try:
        done, total, current = value["completed"], value["planned"], value["current_key"]
        if (value["round"] != plan["round"] or value["host"] != host
                or type(done) is not int or type(total) is not int or total != len(keys)
                or not 0 <= done <= total or (current is None) != (done == total)
                or current is not None and current not in keys
                or value.get("paused") is not None and (type(value["paused"]) is not int
                                                        or value["paused"] < 1 or current is None)
                or value.get("last_key") is not None and value["last_key"] not in keys
                or value.get("last_status") not in (None, "PASS", "FAIL", "BLOCKED", "NOT APPLICABLE", "NOT RUN", "ERROR")):
            return None
        timestamp(value["updated"])
    except (KeyError, TypeError, ValueError):
        return None
    return value


def record_progress(state, plan, host, folder):
    value = observed_progress(state, plan, host)
    if not value:
        return None
    done, total, current = value["completed"], value["planned"], value["current_key"]
    atomic_json(folder / "progress.json", value)
    if value.get("paused"):
        current = "paused before " + current
    print(f"{host} {done}/{total} complete · {current or 'finalizing'} · {value['updated']}", flush=True)
    return value
