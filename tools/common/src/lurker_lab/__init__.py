"""Independent host setup, build and package QA tools."""

from pathlib import Path


def package_roots(package, owner=None):
    """The checkout has four source roots. Wheels and worker ZIPs have one."""
    package = Path(package)
    if package.parts[-4:] != ("tools", "common", "src", "lurker_lab"):
        return (package,)
    tools = package.parents[2]
    siblings = (owner,) if owner else ("environment", "build", "qa")
    return (package, *(tools / name / "src/lurker_lab" for name in siblings))


__path__.extend(str(path) for path in package_roots(Path(__file__).parent)[1:])
