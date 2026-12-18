"""Independent, fixed paths for native desktop package inspection."""

APP_ID = "io.lurker.desktop"
ENTRY = f"assets/desktop/{APP_ID}.desktop"
MASTER = "assets/branding/lurker.svg"
GENERATED = "assets/branding/generated"
MANIFEST = GENERATED + "/manifest.json"
SIZES = (16, 22, 24, 32, 48, 64, 96, 128, 256, 512, 1024)
EXPORTS = {n: f"{GENERATED}/lurker-{n}.png" for n in SIZES}


def desktop_assets():
    assets = {
        ENTRY: f"share/applications/{APP_ID}.desktop",
        MASTER: f"share/icons/hicolor/scalable/apps/{APP_ID}.svg",
    }
    for size, name in EXPORTS.items():
        directory = "512x512@2" if size == 1024 else f"{size}x{size}"
        assets[name] = f"share/icons/hicolor/{directory}/apps/{APP_ID}.png"
    return assets


DESKTOP_ASSETS = desktop_assets()
DESKTOP_PATHS = frozenset(DESKTOP_ASSETS.values())


def bsd_conflicts(prefix):
    """Public leaves and private roots, excluding shared XDG directories."""
    paths = ("bin/lurker", "bin/lurker-helper", "bin/lurker-desktop",
             "libexec/lurker", "share/lurker", *sorted(DESKTOP_PATHS))
    return tuple("/" + prefix + name for name in paths)
