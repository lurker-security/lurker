"""Prepare the installed mapper on the current DragonFly boot under the case lock."""

from lurker_lab.common.dragonfly_mapper import EXPECTED, LOAD, snapshot


def prepare_mapper(case, identity, environment):
    if identity.system != "DragonFly" or identity.host_id != "dragonflybsd":
        raise ValueError("invalid DragonFly mapper assignment")
    before = snapshot(identity)
    if before == EXPECTED:
        return
    result = case.operation("prepare-dragonfly-mapper",
                            [identity.sudo, "-n", "--", "/bin/sh", "-c", LOAD, "lurker-lab-dragonfly-mapper"],
                            case.work, environment, timeout_seconds=60)
    if result["status"] != "completed" or case.retained:
        raise ValueError("DragonFly module loader did not terminate cleanly")
    after = snapshot(identity)
    case.add_evidence("mapper-preparation", {"before": before, "after": after, "exit": result["exit"]})
    if result["exit"] != 0 or after != EXPECTED:
        case.block("setup", {"capability": "setting.dragonfly.device-mapper", "observed": after,
                             "problem": "installed crypt and linear targets could not be activated"})
