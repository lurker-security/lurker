"""Check the installed CLI close command after a DragonFly worker loss."""

from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

from lurker_lab.suites.dragonfly.dragonfly_folder_lifecycle import DragonFlyFolderLifecycle


class DragonFlyFolderLifecycleTests(unittest.TestCase):
    def test_fault_close_uses_the_original_ciphertext_directory(self):
        lifecycle = DragonFlyFolderLifecycle.__new__(DragonFlyFolderLifecycle)
        lifecycle.cli = '/usr/local/bin/lurker'
        lifecycle.sudo = '/usr/local/bin/sudo'
        lifecycle.backend = 'cryptomator'
        lifecycle.vault = Path('/var/db/lurker-lab/dfly-h2/test-transaction/backing/data/vault')
        lifecycle.point = Path('/var/db/lurker-lab/dfly-h2/test-transaction/payload/mount')
        lifecycle.environment = {'PATH': '/usr/local/bin:/usr/bin:/bin'}
        lifecycle.case = SimpleNamespace(work=Path('/private/case'), operation=Mock(), cleanup_operation=Mock())
        argv = [lifecycle.sudo, '-n', '--', lifecycle.cli, 'unmount', '--method', lifecycle.backend, str(lifecycle.vault)]
        lifecycle.close_fault_through_cli()
        lifecycle.case.operation.assert_called_once_with('fault-close-cli', argv, lifecycle.case.work,
                                                         lifecycle.environment, timeout_seconds=150)
        lifecycle.close_fault_through_cli(cleanup=True)
        lifecycle.case.cleanup_operation.assert_called_once_with('fault-close-cli', argv, lifecycle.case.work,
                                                                 lifecycle.environment, timeout_seconds=150)
