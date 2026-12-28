import json
import unittest
from importlib.resources import files


def luminance(hex_color):
    channels = (int(hex_color[index : index + 2], 16) / 255 for index in (1, 3, 5))
    return sum(
        (v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4) * weight
        for v, weight in zip(channels, (0.2126, 0.7152, 0.0722), strict=True)
    )


class ThemeTests(unittest.TestCase):
    def test_complete_shared_palettes_and_readable_labels(self):
        themes = json.loads(files("lurker_build.center").joinpath("themes.json").read_text())
        self.assertEqual(
            set(themes),
            {
                f"{family}-{mode}"
                for family in ("material", "monokai", "solarized")
                for mode in ("dark", "light")
            },
        )
        for key, palette in themes.items():
            self.assertEqual(palette["name"], key.replace("-", " ").title())
            self.assertEqual(palette["dark"], key.endswith("-dark"))
            pairs = [
                (bg, label)
                for bg in ("bg", "surface", "log")
                for label in ("text", "muted", "accent", "good", "bad", "warn")
            ]
            for bg, label in [*pairs, ("accent", "onAccent")]:
                with self.subTest(theme=key, bg=bg, label=label):
                    dark, light = sorted((luminance(palette[bg]), luminance(palette[label])))
                    self.assertGreaterEqual((light + 0.05) / (dark + 0.05), 4.5)
