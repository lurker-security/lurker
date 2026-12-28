"""Map canonical specifications to derived distribution assets without copies in Git."""

from importlib.resources import files
from pathlib import Path


ASSETS = {"_assets/icon-manifest.json": "fixtures/icon-manifest.json",
          "_assets/lurker.desktop": "fixtures/lurker.desktop",
          "_assets/report.html.j2": "templates/report.html.j2",
          "_assets/product-report.html.j2": "templates/product-report.html.j2",
          "_assets/full-report.html.j2": "templates/full-report.html.j2",
          "_assets/report-labels.json": "templates/report-labels.json",
          "_assets/test-modules.toml": "conf/test-modules.toml",
          "_assets/reader-seeds.json": "fixtures/reader-seeds.json",
          **{"suites/payloads/" + name: "fixtures/" + name for name in
             ("bitcoin.pdf", "bitcoin.LICENSE", "ethereum.pdf", "transformer.pdf", "reader-seeds-v1.tar.gz")}}


def source_path(package, name):
    package = Path(package)
    if name in ASSETS and package.parent.name == "src":
        return package.parents[1] / ASSETS[name]
    return package / name


def asset_path(name):
    return source_path(Path(__file__).resolve().parents[1], name)


def asset_bytes(name):
    """Read the packaged copy in wheels and worker ZIPs, or the checkout original."""
    resource = files("lurker_lab").joinpath(name)
    if resource.is_file():
        return resource.read_bytes()
    return asset_path(name).read_bytes()


def read_test_modules():
    """Use the same switches for package prerequisites and QA dispatch."""
    import tomllib

    modules = tomllib.loads(asset_bytes("_assets/test-modules.toml").decode())
    if (modules.keys() != {"desktop", "experimental_filesystems"}
            or type(modules["desktop"]) is not bool
            or modules["experimental_filesystems"] is not False):
        raise ValueError("Invalid test modules. Experimental filesystem tests must stay disabled.")
    return modules
