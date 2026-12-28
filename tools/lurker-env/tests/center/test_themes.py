import json
from pathlib import Path


def luminance(color):
    def linear(byte):
        value = byte / 255
        return value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4

    r, g, b = bytes.fromhex(color.removeprefix("#"))
    return 0.2126 * linear(r) + 0.7152 * linear(g) + 0.0722 * linear(b)


def test_all_palettes_have_readable_labels_and_log_colors():
    path = Path(__file__).resolve().parents[2] / "conf/themes.json"
    themes = json.loads(path.read_text())
    assert set(themes) == {
        f"{theme}-{mode}" for theme in ("material", "monokai", "solarized") for mode in ("light", "dark")
    }
    pairs = {
        "surface": ["text", "muted", "accent", "green", "red", "amber", "blue"],
        "background": ["text", "muted", "accent"],
        "accent": ["onAccent"],
        "terminal": ["output", "timestamp", "highlight"],
    }
    for key, theme in themes.items():
        assert theme["dark"] == key.endswith("-dark")
        assert theme["name"] == key.replace("-", " ").title()
        for base, labels in pairs.items():
            for label in labels:
                dark, light = sorted([luminance(theme[base]), luminance(theme[label])])
                assert (light + 0.05) / (dark + 0.05) >= 4.5, (key, base, label)
