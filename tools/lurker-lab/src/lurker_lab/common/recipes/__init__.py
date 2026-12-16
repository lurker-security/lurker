"""Build inputs and component identities."""

from pathlib import Path


def checkout_scripts(source):
    """Use the selected product revision's recipes, including pre-move checkouts."""
    source = Path(source)
    scripts = source / "tools/lurker-lab/scripts"
    if not scripts.exists() and (source / "scripts").is_dir():
        return source / "scripts"
    return scripts


def prerequisite_scripts(source):
    """Read host builders from the selected checkout, including earlier releases."""
    scripts = Path(source) / "tools/environment/scripts"
    return scripts if scripts.is_dir() else checkout_scripts(source) / "prerequisites"
