import json
from pathlib import Path


def contrast(one, two):
    def luminance(color):
        channels = [int(color[i : i + 2], 16) / 255 for i in (1, 3, 5)]
        return sum(
            factor * (value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4)
            for value, factor in zip(channels, (0.2126, 0.7152, 0.0722), strict=True)
        )

    lower, upper = sorted((luminance(one), luminance(two)))
    return (upper + 0.05) / (lower + 0.05)


def test_shared_palettes_keep_labels_and_primary_actions_legible():
    themes = json.loads((Path(__file__).parents[2] / "conf/themes.json").read_text())
    assert set(themes) == {
        f"{family}-{mode}" for family in ("material", "monokai", "solarized") for mode in ("dark", "light")
    }
    for key, theme in themes.items():
        assert key == theme["name"].lower().replace(" ", "-")
        assert key.endswith("-" + theme["mode"])
        assert contrast(theme["accent"], theme["onAccent"]) >= 4.5
        for surface in ("surface", "background", "raised"):
            for label in ("text", "muted", "accent", "success", "warning", "danger"):
                assert contrast(theme[surface], theme[label]) >= 4.5, (key, surface, label)
