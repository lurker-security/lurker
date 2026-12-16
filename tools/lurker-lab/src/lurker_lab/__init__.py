"""Independent host setup, build and package QA tools."""

from pathlib import Path


def package_roots(package):
    """The checkout has four source roots. Wheels and worker ZIPs have one."""
    package = Path(package)
    if package.parts[-4:] != ("tools", "common", "src", "lurker_lab"):
        return (package,)
    tools = package.parents[2]
    return (package, *(tools / name / "src/lurker_lab" for name in ("environment", "build", "qa")))


__path__.extend(str(path) for path in package_roots(Path(__file__).parent)[1:])
