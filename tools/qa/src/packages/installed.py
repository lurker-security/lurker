"""Verify an admitted native CLI and isolate installed runtime commands."""

from .installed_files import observe_files
from ..interfaces.private_cleanup import grant_directories
from lurker_lab.suites.macos.macos_guard import trusted_path
from lurker_lab.suites.macos.macos_tree import observe_app_files
import re


def installed_under_lock(state, owner):
    return (isinstance(owner, dict) and state.get("package_transaction", {}).get(
        "lock", state.get("verified_installation_lock")) == owner)


def macos_candidate(installed, state):
    transaction = installed.get("transaction")
    if transaction is None and installed.get("existing") is True:
        app = "/Applications/Lurker.app"
        if installed["path"] != app + "/Contents/MacOS/lurker":
            raise ValueError("existing Mac CLI differs from the verified application layout")
        trusted_path(installed["path"])
        return observe_app_files(trusted_path(app, True), installed["files"])
    owner = state.get("package_transaction", {})
    if (not isinstance(transaction, str) or re.fullmatch("[a-f0-9]{32}", transaction) is None
            or owner.get("id") != transaction or owner.get("restored") is not False
            or installed["sha256"] != state.get("candidate", {}).get("sha256")
            or installed["files"] != state.get("candidate", {}).get("files")):
        raise ValueError("installed Mac CLI lacks its active native package transaction")
    app = "/opt/srv/build/lurker/protected/macos-apps/" + transaction + "/Lurker.app"
    if installed["path"] != app + "/Contents/MacOS/lurker":
        raise ValueError("installed CLI differs from the admitted native package layout")
    trusted_path(installed["path"])
    return observe_app_files(trusted_path(app, True), installed["files"])


def installed_candidate(case, state):
    installed = state["installed"]
    layout = installed.get("layout", "linux")
    expected = {"linux": "/usr/lib/lurker/bin/lurker", "pkg": "/usr/local/bin/lurker",
                "netbsd": "/usr/pkg/bin/lurker", "openbsd": "/usr/local/bin/lurker"}
    if layout != "macos" and (layout not in expected or installed["path"] != expected[layout]):
        raise ValueError("installed CLI differs from the admitted native package layout")
    case.artifact_sha256 = installed["sha256"]
    observation = macos_candidate(installed, state) if layout == "macos" else observe_files(installed["files"], layout=layout)
    case.add_evidence("installed-candidate", observation)
    case.check("installed-artifact-match", observation["bytes_match"] and observation["admin_owned"])
    return installed["path"]


def private_environment(case, inputs):
    home, temporary = grant_directories(case, "home", "tmp")
    runtime = {name: value for name, value in inputs.environment.items() if name in {"PATH", "USER", "LOGNAME"}}
    return runtime | {"HOME": str(home), "TMPDIR": str(temporary)}


