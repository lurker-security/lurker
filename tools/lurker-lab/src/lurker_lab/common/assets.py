"""Map canonical specifications to derived distribution assets without copies in Git."""

from pathlib import Path


ASSETS = {"_assets/report.html.j2": "DIRECTIVES/TEST_SUITES/report.html.j2",
          "_assets/full-report.html.j2": "DIRECTIVES/TEST_SUITES/full-report.html.j2",
          "_assets/report-labels.json": "DIRECTIVES/TEST_SUITES/report-labels.json",
          "_assets/signatures/release-signatures.py": "tools/lurker-lab/scripts/checks/release-signatures.py",
          "_assets/signatures/test-release-signatures.py": "tools/lurker-lab/scripts/checks/test-release-signatures.py",
          "_assets/signatures/test-openbsd-package-signatures.py": "tools/lurker-lab/scripts/checks/test-openbsd-package-signatures.py",
          "_assets/reader-seeds.json": "DIRECTIVES/TEST_SUITES/recipes/reader-seeds.json",
          "_assets/linux-recovery/test-folder-crash.py": "tools/lurker-lab/scripts/checks/test-folder-crash.py",
          "_assets/linux-recovery/test-folder-fault.py": "tools/lurker-lab/scripts/checks/test-folder-fault.py",
          "_assets/linux-recovery/test-folder-io-error.py": "tools/lurker-lab/scripts/checks/test-folder-io-error.py",
          "_assets/linux-recovery/test-linux-package.py": "tools/lurker-lab/scripts/checks/test-linux-package.py",
          "_assets/linux-recovery/test-folder-backends.py": "tools/lurker-lab/scripts/checks/test-folder-backends.py",
          "_assets/power/powerloss_case.py": "tools/lurker-lab/scripts/checks/powerloss_case.py",
          "_assets/power/powerloss_workload.py": "tools/lurker-lab/scripts/checks/powerloss_workload.py",
          "_assets/dragonfly-platform/test-backends.py": "tools/lurker-lab/scripts/checks/test-backends.py",
          "_assets/openbsd-platform/test-openbsd-raid1c.py": "tools/lurker-lab/scripts/checks/test-openbsd-raid1c.py",
          "_assets/dragonfly-platform/gocryptfs/recovery.py": "tools/lurker-lab/scripts/checks/dragonfly/recovery.py",
          "_assets/dragonfly-platform/gocryptfs/installed_product.py": "tools/lurker-lab/scripts/checks/dragonfly/installed_product.py",
          "_assets/bsd-readers/test-openbsd-filesystem-imports.py": "tools/lurker-lab/scripts/checks/test-openbsd-filesystem-imports.py",
          "_assets/bsd-readers/test-freebsd-filesystem-imports.py": "tools/lurker-lab/scripts/checks/test-freebsd-filesystem-imports.py",
          "_assets/bsd-readers/test-filesystem-cli.py": "tools/lurker-lab/scripts/checks/test-filesystem-cli.py",
          "_assets/bsd-readers/native_mount_snapshot.py": "tools/lurker-lab/scripts/checks/native_mount_snapshot.py",
          "_assets/freebsd-platform/test-freebsd-ufs2-pefs.py": "tools/lurker-lab/scripts/checks/test-freebsd-ufs2-pefs.py",
          "_assets/freebsd-platform/test-freebsd-cryfs-backing.py": "tools/lurker-lab/scripts/checks/test-freebsd-cryfs-backing.py",
          "_assets/freebsd-platform/test-freebsd-cryptomator-busy.py": "tools/lurker-lab/scripts/checks/test-freebsd-cryptomator-busy.py",
          "_assets/freebsd-platform/test-freebsd-guardian-close.py": "tools/lurker-lab/scripts/checks/test-freebsd-guardian-close.py",
          "_assets/freebsd-platform/test-freebsd-partition-identity.py": "tools/lurker-lab/scripts/checks/test-freebsd-partition-identity.py",
          "_assets/freebsd-platform/test-freebsd-shutdown-cohort.py": "tools/lurker-lab/scripts/checks/test-freebsd-shutdown-cohort.py"}


def source_path(package, name):
    package = Path(package)
    if name in ASSETS:
        canonical = package.parents[3] / ASSETS[name]
        if canonical.is_file():
            return canonical
    return package / name
