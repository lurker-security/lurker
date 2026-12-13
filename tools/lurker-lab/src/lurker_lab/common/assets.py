"""Map canonical specifications to derived distribution assets without copies in Git."""

from pathlib import Path


ASSETS = {"_assets/report.html.j2": "DIRECTIVES/TEST_SUITES/report.html.j2",
          "_assets/full-report.html.j2": "DIRECTIVES/TEST_SUITES/full-report.html.j2",
          "_assets/report-labels.json": "DIRECTIVES/TEST_SUITES/report-labels.json",
          "_assets/signatures/release-signatures.py": "scripts/release-signatures.py",
          "_assets/signatures/test-release-signatures.py": "scripts/test-release-signatures.py",
          "_assets/signatures/test-openbsd-package-signatures.py": "scripts/test-openbsd-package-signatures.py",
          "_assets/reader-seeds.json": "DIRECTIVES/TEST_SUITES/recipes/reader-seeds.json",
          "_assets/macos-startup-text.json": "DIRECTIVES/TEST_SUITES/recipes/macos-startup-text.json",
          "_assets/linux-recovery/test-folder-crash.py": "scripts/test-folder-crash.py",
          "_assets/linux-recovery/test-folder-fault.py": "scripts/test-folder-fault.py",
          "_assets/linux-recovery/test-folder-io-error.py": "scripts/test-folder-io-error.py",
          "_assets/linux-recovery/test-linux-package.py": "scripts/test-linux-package.py",
          "_assets/linux-recovery/test-folder-backends.py": "scripts/test-folder-backends.py",
          "_assets/power/powerloss_case.py": "scripts/powerloss_case.py",
          "_assets/power/powerloss_workload.py": "scripts/powerloss_workload.py",
          "_assets/dragonfly-platform/test-backends.py": "scripts/test-backends.py",
          "_assets/openbsd-platform/test-openbsd-raid1c.py": "scripts/test-openbsd-raid1c.py",
          "_assets/dragonfly-platform/gocryptfs/recovery.py": "native/folder/gocryptfs/dragonfly/recovery.py",
          "_assets/dragonfly-platform/gocryptfs/product.py": "native/folder/gocryptfs/dragonfly/product.py",
          "_assets/dragonfly-platform/gocryptfs/pilot.py": "native/folder/gocryptfs/dragonfly/pilot.py",
          "_assets/dragonfly-platform/gocryptfs/backing.py": "native/folder/gocryptfs/dragonfly/backing.py",
          "_assets/bsd-readers/test-openbsd-filesystem-imports.py": "scripts/test-openbsd-filesystem-imports.py",
          "_assets/bsd-readers/test-freebsd-filesystem-imports.py": "scripts/test-freebsd-filesystem-imports.py",
          "_assets/bsd-readers/test-filesystem-cli.py": "scripts/test-filesystem-cli.py",
          "_assets/bsd-readers/native_mount_snapshot.py": "scripts/native_mount_snapshot.py",
          "_assets/freebsd-platform/test-freebsd-ufs2-pefs.py": "scripts/test-freebsd-ufs2-pefs.py",
          "_assets/freebsd-platform/test-freebsd-cryfs-backing.py": "scripts/test-freebsd-cryfs-backing.py",
          "_assets/freebsd-platform/test-freebsd-cryptomator-busy.py": "scripts/test-freebsd-cryptomator-busy.py",
          "_assets/freebsd-platform/test-freebsd-guardian-close.py": "scripts/test-freebsd-guardian-close.py",
          "_assets/freebsd-platform/test-freebsd-partition-identity.py": "scripts/test-freebsd-partition-identity.py",
          "_assets/freebsd-platform/test-freebsd-shutdown-cohort.py": "scripts/test-freebsd-shutdown-cohort.py"}


def source_path(package, name):
    package = Path(package)
    if name in ASSETS:
        canonical = package.parents[3] / ASSETS[name]
        if canonical.is_file():
            return canonical
    return package / name
