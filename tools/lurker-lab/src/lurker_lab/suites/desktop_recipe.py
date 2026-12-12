"""S05 native window recipes with a fixed startup text check on X11."""

from .catalog import assertion, key_for
from .helper_recipe import helper_system


def desktop_smoke_recipe(host):
    system = helper_system(host)
    if system == "Darwin":
        return macos_desktop_recipe(host)
    parts = key_for(host, "S05").split("/")
    parts[7], parts[-1] = "desktop", "x11-startup-text"
    names = ("installed-artifact-match", "installed-desktop-admitted", "software-renderer-build",
             "storage-inventory-readable", "display-observer-compiled", "display-run-completed", "display-result-valid",
             "display-ready", "owned-window-visible", "software-backend-selected", "normal-close-sent")
    assertions = [assertion(name) for name in names]
    assertions.extend([assertion("desktop-exit", 0), assertion("display-clean"), assertion("desktop-run-passed"),
                       assertion("startup-text-readable"), assertion("installed-source-unchanged"), assertion("storage-unchanged")])
    return {"schema": 1, "key": "/".join(parts), "id": "S05", "host": host, "suite": "smoke",
            "operation": "desktop-smoke", "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user", "phase": "exercise",
            "cleanup": "release-private-display-and-inventory", "assertions": assertions,
            "parameters": {"system": system, "display": "private-authenticated-x11", "backend": "winit-software",
                           "coverage": "window-and-startup-text", "font_readability": "fixed-x11-text",
                           "close_protocol": "WM_DELETE_WINDOW", "application_signals": "forbidden"}}


def macos_desktop_recipe(host, *, startup_text=False):
    parts = key_for(host, "S05").split("/")
    parts[7], parts[-1] = "desktop", "macos-startup-text" if startup_text else "macos-window-only"
    names = ("installed-artifact-match", "installed-desktop-admitted", "software-renderer-build",
             "storage-inventory-readable", "display-run-completed", "display-result-valid",
             "owned-window-visible", "software-backend-selected", "normal-close-sent")
    assertions = [assertion(name) for name in names]
    assertions.extend([assertion("desktop-exit", 0), assertion("desktop-run-passed"),
                       assertion("installed-source-unchanged"), assertion("storage-unchanged")])
    if startup_text:
        assertions.insert(4, assertion("startup-capture-probe-compiled"))
        assertions.insert(-3, assertion("startup-text-readable"))
    return {"schema": 1, "key": "/".join(parts), "id": "S05", "host": host, "suite": "smoke",
            "operation": "macos-desktop-smoke", "artifact_kind": "installed", "timeout_seconds": 600,
            "requires": [key_for(host, "B05")], "fixture": "installed", "privilege": "login-user", "phase": "exercise",
            "cleanup": "release-owned-macos-desktop", "assertions": assertions,
            "parameters": {"system": "Darwin", "display": "macos-console", "backend": "winit-software",
                           "coverage": "window-and-startup-text" if startup_text else "window-lifecycle",
                           "font_readability": "fixed-macos-text" if startup_text else "unverified",
                           "close_protocol": "AXCloseButton", "application_signals": "forbidden"}}
