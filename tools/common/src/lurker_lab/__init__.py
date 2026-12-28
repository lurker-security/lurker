"""Standalone support package for the legacy lurker-lab wheel."""

from pathlib import Path


def package_roots(package):
    """The three command projects each have their own package root."""
    return {"": Path(package)}
