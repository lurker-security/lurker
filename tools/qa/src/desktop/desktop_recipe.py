"""Installed desktop window and control recipes."""

from lurker_lab.suites.planning.catalog import assertion, key_for
from lurker_lab.suites.interfaces.helper_recipe import helper_system


def desktop_smoke_recipe(host):
    system = helper_system(host)
    if system == "Darwin":
        return macos_desktop_recipe(host)
    return _x11_recipe(host, system, "S05", "x11-window-lifecycle", "desktop-smoke")


def desktop_controls_recipe(host, *, workflow=None):
    system = helper_system(host)
    from .desktop_files import WORKFLOWS as files
    from .desktop_shredder import WORKFLOW as shredder
    if workflow in files or (system != "Darwin" and workflow == shredder):
        if system == "Darwin":
            from ..macos.macos_desktop_controls import macos_controls_recipe
            return macos_controls_recipe(host, workflow=workflow)
        return _x11_recipe(host, system, "S10", workflow, "desktop-controls")
    if system == "Darwin":
        if workflow is not None:
            raise ValueError("The Mac uses its own control checks.")
        from ..macos.macos_desktop_controls import macos_controls_recipe
        return macos_controls_recipe(host)
    return _x11_recipe(host, system, "S09", workflow or "x11-controls", "desktop-controls")


def _x11_recipe(host, system, identifier, variant, operation):
    parts = key_for(host, identifier).split("/")
    parts[7], parts[-1] = "desktop", variant
    names = ("installed-artifact-match", "installed-desktop-admitted",
             "storage-inventory-readable", "display-observer-compiled", "display-run-completed", "display-result-valid",
             "display-ready", "owned-window-visible", "owned-window-responsive",
             "software-backend-selected")
    parameters = {"system": system, "display": "private-authenticated-x11", "backend": "winit-software",
                  "coverage": "window-lifecycle", "response_protocol": "_NET_WM_PING",
                  "close_protocol": "WM_DELETE_WINDOW", "application_signals": "forbidden"}
    if identifier == "S09":
        from .desktop_controls import WORKFLOWS
        if variant not in WORKFLOWS:
            raise ValueError("Unknown desktop workflow")
        labels = WORKFLOWS[variant]
        parameters.update(coverage="scripted-input", screenshots=list(labels))
        names += tuple("control-" + label for label in labels)
    if identifier == "S10":
        from .desktop_files import WORKFLOWS
        from .desktop_shredder import STEPS, WORKFLOW
        label, steps = ("shredder-form", STEPS) if variant == WORKFLOW else ("file-form", WORKFLOWS[variant])
        parts[5] = "file"
        if variant == "file-round-trip":
            parts[2], parts[8] = "age", "passphrase"
        parameters.update(coverage="scripted-input", screenshots=[label], actions=list(steps))
        names += ("control-" + label, *steps, "private-files-removed")
    assertions = [assertion(name) for name in (*names, "normal-close-sent")]
    assertions.extend([assertion("desktop-exit", 0), assertion("display-clean"), assertion("desktop-run-passed"),
                       assertion("installed-source-unchanged"), assertion("storage-unchanged")])
    return {"schema": 1, "key": "/".join(parts), "id": identifier, "host": host, "suite": "smoke",
            "operation": operation, "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user", "phase": "exercise",
            "cleanup": "release-private-display-and-inventory", "assertions": assertions,
            "parameters": parameters}


def macos_desktop_recipe(host):
    parts = key_for(host, "S05").split("/")
    parts[7], parts[-1] = "desktop", "macos-accessible-window"
    names = ("installed-artifact-match", "installed-desktop-admitted",
             "storage-inventory-readable", "display-run-completed", "display-result-valid",
             "owned-window-visible", "focused-window-confirmed", "software-backend-selected", "normal-close-sent")
    assertions = [assertion(name) for name in names]
    assertions.extend([assertion("desktop-exit", 0), assertion("desktop-run-passed"),
                       assertion("installed-source-unchanged"), assertion("storage-unchanged")])
    return {"schema": 1, "key": "/".join(parts), "id": "S05", "host": host, "suite": "smoke",
            "operation": "macos-desktop-smoke", "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user", "phase": "exercise",
            "cleanup": "release-owned-macos-desktop", "assertions": assertions,
            "parameters": {"system": "Darwin", "display": "macos-console", "backend": "winit-software",
                           "coverage": "accessible-window-lifecycle",
                           "close_protocol": "AXCloseButton", "application_signals": "forbidden"}}
