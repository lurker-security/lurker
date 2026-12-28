"""Translate the shared command center palettes into Textual themes."""

from textual.theme import Theme

from ..center.preferences import DEFAULT, PALETTES, save, saved

__all__ = ["DEFAULT", "PALETTES", "register", "save", "saved"]


def register(app):
    for name, colors in PALETTES.items():
        app.register_theme(
            Theme(
                name=name,
                primary=colors["accent"],
                secondary=colors["muted"],
                accent=colors["accent"],
                foreground=colors["text"],
                background=colors["bg"],
                surface=colors["surface"],
                panel=colors["raised"],
                success=colors["good"],
                warning=colors["warn"],
                error=colors["bad"],
                dark=colors["dark"],
                variables={
                    "line": colors["line"],
                    "muted": colors["muted"],
                    "log": colors["log"],
                    "on-accent": colors["onAccent"],
                    "text": colors["text"],
                    "border": colors["line"],
                    "border-blurred": colors["line"],
                    "footer-background": colors["surface"],
                    "footer-key-foreground": colors["accent"],
                },
            )
        )
