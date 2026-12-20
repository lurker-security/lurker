"""Independent host setup, build and package QA tools."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import sys


def package_roots(package, owner=None):
    """Map package names to the checkout sources or a single installed root."""
    package = Path(package)
    roots = {"": package}
    if package.parts[-4:] != ("tools", "common", "src", "lurker_lab"):
        return roots
    tools = package.parents[2]
    for directory, name in (("environment", "environment"), ("build", "build"), ("qa", "suites")):
        if owner is None or owner == directory:
            roots[name] = tools / directory / "src"
    return roots


# In a checkout each tool's src/ is its package. Wheels and workers use normal imports.
for name, root in package_roots(Path(__file__).parent).items():
    if name and (root / "__init__.py").is_file():
        spec = spec_from_file_location(f"{__name__}.{name}", root / "__init__.py")
        module = module_from_spec(spec)
        sys.modules[spec.name] = globals()[name] = module
        spec.loader.exec_module(module)
