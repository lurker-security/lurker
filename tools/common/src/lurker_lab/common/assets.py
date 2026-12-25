"""Map canonical specifications to derived distribution assets without copies in Git."""

from importlib.resources import files
from pathlib import Path

from lurker_lab import package_roots


ASSETS = {"_assets/icon-manifest.json": "assets/branding/generated/manifest.json",
          "_assets/lurker.desktop": "assets/desktop/io.lurker.desktop.desktop",
          "_assets/report.html.j2": "tools/qa/templates/report.html.j2",
          "_assets/product-report.html.j2": "tools/qa/templates/product-report.html.j2",
          "_assets/mount-probe.c": "tools/qa/cases/mount-probe.c",
          "_assets/x11-probe.c": "tools/qa/cases/x11-probe.c",
          "_assets/full-report.html.j2": "tools/qa/templates/full-report.html.j2",
          "_assets/report-labels.json": "tools/qa/templates/report-labels.json",
          "_assets/test-modules.toml": "tools/conf/test-modules.toml",
          "_assets/reader-seeds.json": "tools/qa/fixtures/reader-seeds.json",
          "_assets/linux-recovery/lab_paths.py": "tools/qa/cases/lab_paths.py",
          "_assets/linux-recovery/test-folder-crash.py": "tools/qa/cases/test-folder-crash.py",
          "_assets/linux-recovery/test-folder-fault.py": "tools/qa/cases/test-folder-fault.py",
          "_assets/linux-recovery/test-folder-io-error.py": "tools/qa/cases/test-folder-io-error.py",
          "_assets/linux-recovery/test-linux-package.py": "tools/qa/cases/test-linux-package.py",
          "_assets/linux-recovery/test-folder-backends.py": "tools/qa/cases/test-folder-backends.py",
          "_assets/power/powerloss_case.py": "tools/qa/cases/powerloss_case.py",
          "_assets/power/powerloss_workload.py": "tools/qa/cases/powerloss_workload.py",
          "_assets/dragonfly-platform/test-backends.py": "tools/qa/cases/test-backends.py",
          "_assets/dragonfly-platform/gocryptfs/recovery.py": "tools/qa/cases/dragonfly/recovery.py",
          "_assets/dragonfly-platform/gocryptfs/installed_product.py": "tools/qa/cases/dragonfly/installed_product.py",
          "_assets/bsd-readers/test-openbsd-filesystem-imports.py": "tools/qa/cases/test-openbsd-filesystem-imports.py",
          "_assets/bsd-readers/test-freebsd-filesystem-imports.py": "tools/qa/cases/test-freebsd-filesystem-imports.py",
          "_assets/bsd-readers/test-filesystem-cli.py": "tools/qa/cases/test-filesystem-cli.py",
          "_assets/bsd-readers/native_mount_snapshot.py": "tools/qa/cases/native_mount_snapshot.py",
          "_assets/freebsd-platform/test-freebsd-ufs2-pefs.py": "tools/qa/cases/test-freebsd-ufs2-pefs.py",
          "_assets/freebsd-platform/test-freebsd-cryptomator-busy.py": "tools/qa/cases/test-freebsd-cryptomator-busy.py",
          "_assets/freebsd-platform/test-freebsd-guardian-close.py": "tools/qa/cases/test-freebsd-guardian-close.py",
          "_assets/freebsd-platform/test-freebsd-partition-identity.py": "tools/qa/cases/test-freebsd-partition-identity.py",
          "_assets/freebsd-platform/test-freebsd-shutdown-cohort.py": "tools/qa/cases/test-freebsd-shutdown-cohort.py"}


def source_path(package, name):
    package = Path(package)
    if name in ASSETS:
        canonical = package.parents[3] / ASSETS[name]
        if canonical.is_file():
            return canonical
    prefix, _, relative = name.partition("/")
    root = package_roots(package).get(prefix)
    if root:
        return root / relative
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
    if (modules.keys() != {"desktop", "physical_disk", "experimental_filesystems"}
            or type(modules["desktop"]) is not bool or modules["physical_disk"] is not False
            or modules["experimental_filesystems"] is not False):
        raise ValueError("Invalid test modules. Physical disk and experimental filesystem tests must stay disabled.")
    return modules
