"""Linux public integration paths in the native package."""

from .desktop_assets import DESKTOP_ASSETS

ASSETS = {source: "usr/" + path for source, path in DESKTOP_ASSETS.items()}
ASSETS["lurker/native/linux/lurker.conf"] = "usr/lib/tmpfiles.d/lurker.conf"
