"""Map canonical specifications to derived distribution assets without copies in Git."""

from pathlib import Path


ASSETS = {"_assets/report.html.j2": "DIRECTIVES/TEST_SUITES/report.html.j2",
          "_assets/reader-seeds.json": "DIRECTIVES/TEST_SUITES/recipes/reader-seeds.json"}


def source_path(package, name):
    package = Path(package)
    if name in ASSETS:
        canonical = package.parents[3] / ASSETS[name]
        if canonical.is_file():
            return canonical
    return package / name
