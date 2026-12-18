"""Linux desktop integration paths in the native package."""

from .desktop_assets import DESKTOP_ASSETS

ASSETS = {source: "usr/" + path for source, path in DESKTOP_ASSETS.items()}
