"""Build inputs and component identities."""

from pathlib import Path


def checkout_scripts(source):
    """Use the selected product revision's recipes, including pre-move checkouts."""
    source = Path(source)
    scripts = source / "tools/lurker-lab/scripts"
    if not scripts.exists() and (source / "scripts").is_dir():
        return source / "scripts"
    return scripts
