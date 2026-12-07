"""Verify an admitted native CLI and isolate installed runtime commands."""

from .installed_files import observe_files


def installed_candidate(case, state):
    installed = state["installed"]
    layout = installed.get("layout", "linux")
    expected = {"linux": "/usr/lib/lurker/bin/lurker", "pkg": "/usr/local/bin/lurker", "netbsd": "/usr/pkg/bin/lurker"}
    if layout not in expected or installed["path"] != expected[layout]:
        raise ValueError("installed CLI differs from the admitted native package layout")
    case.artifact_sha256 = installed["sha256"]
    observation = observe_files(installed["files"], layout=layout)
    case.add_evidence("installed-candidate", observation)
    case.check("installed-artifact-match", observation["bytes_match"] and observation["admin_owned"])
    return installed["path"]


def private_environment(case, inputs):
    home, temporary = case.work / "home", case.work / "tmp"
    home.mkdir(mode=0o700)
    temporary.mkdir(mode=0o700)
    runtime = {name: value for name, value in inputs.environment.items() if name in {"PATH", "USER", "LOGNAME"}}
    return runtime | {"HOME": str(home), "TMPDIR": str(temporary)}


