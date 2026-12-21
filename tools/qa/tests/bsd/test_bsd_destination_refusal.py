from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch

from lurker_lab.common.records import atomic_bytes
from lurker_lab.suites.bsd.bsd_destination_refusal import SENTINEL, object_snapshot, protected_destination


class DestinationChecks(TestCase):
    def test_parent_group_does_not_change_the_required_private_file(self):
        with tempfile.TemporaryDirectory() as root:
            parent = Path(root).lstat()
            target = Path(root) / "existing-container"
            atomic_bytes(target, SENTINEL)
            original = object_snapshot(target)
            with patch("os.getgid", return_value=parent.st_gid + 1):
                self.assertTrue(protected_destination(original, parent, parent.st_uid))
                for change in (dict(gid=parent.st_gid + 2), dict(uid=parent.st_uid + 1),
                               dict(mode=0o100644), dict(links=2), dict(sha256="0" * 64)):
                    self.assertFalse(protected_destination(original | change, parent, parent.st_uid))
