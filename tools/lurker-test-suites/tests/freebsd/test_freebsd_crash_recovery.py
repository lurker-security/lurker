"""Exercise journal and underlay checks without mounting or unmounting a filesystem."""

import errno
import json
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.common.mount_paths import mount_root_metadata
from lurker_lab.common.records import atomic_json
from lurker_lab.suites.directories.directory_preferences import DirectoryPreferences
from lurker_lab.suites.freebsd import freebsd_crash_recovery as recovery


class CrashRelease(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.folder = self.root / 'session-12-34'
        source, point = self.root / 'vault', self.root / 'mount'
        for path in (self.folder, source, point):
            path.mkdir(mode=0o700)
        (self.root / 'lock').touch(mode=0o600)
        endpoint = self.folder / 'control.sock'
        with socket.socket(socket.AF_UNIX) as server:
            server.bind(str(endpoint))
        endpoint.chmod(0o600)
        self.enterContext(patch('lurker_lab.suites.storage.storage_inventory.directory_runtime', return_value=self.root))

        def identity(path):
            return dict(device=path.stat().st_dev, inode=path.stat().st_ino)

        mount = dict(mountpoint=str(point), filesystem='fusefs', source='lurker-cryptomator-' + 'f' * 32,
                     mount_id='fsid:f1ff00eded000000', root=dict(device=4, inode=1))
        native = dict(fsid=list(bytes.fromhex(mount['mount_id'][5:])), source=mount['source'], target=str(point),
                      filesystem='fusefs')
        fields = dict(source=str(source), source_identity=identity(source), mountpoint=str(point),
                      backend='cryptomator', readonly=False)
        worker, monitor = dict(pid=111, birth='1:1'), dict(pid=222, birth='1:2')
        binding = dict(**fields, journal=identity(self.folder), name=self.folder.name, worker=worker, monitor=monitor)
        self.session = dict(**fields, managed_underlay=identity(point), mounted_directory=mount['root'], schema=2,
                            managed={'protocol': 1}, boot_id=list(range(16)), process=worker, supervisor=monitor,
                            mount_identity='freebsd-fsid:' + json.dumps(native))
        self.result = dict(code=None, signal=9, closed_ack=False)
        for name, record in [('backend-process', worker), ('backend-ready', True), ('backend-result', self.result),
                             ('session', self.session)]:
            atomic_json(self.folder / (name + '.json'), record)
        self.fixture = MagicMock(backend='cryptomator', vault=source, point=point)
        self.fixture.identity.system = 'FreeBSD'
        self.fixture.probe.process.return_value = {'absent': True}
        self.fixture.native_session_matches = lambda *args: DirectoryPreferences.native_session_matches(self.fixture, *args)
        grant = dict(interruption=dict(binding=binding, released=False), processes=[111, 222], mount=mount,
                     cipher=mount_root_metadata(source.lstat()), underlay=mount_root_metadata(point.lstat()))
        self.fixture.cipher = grant['cipher']
        self.args = (self.fixture, grant, dict(binding=binding, helper='stub'), self.root / 'intent')
        self.release = self.enterContext(patch.object(recovery, 'crash_probe')).return_value
        self.release.return_value = 0

    def test_one_release_and_two_cached_absence_checks(self):
        recovery.release_interrupted_worker(*self.args)
        self.assertEqual([c.args[-1] for c in self.release.call_args_list], [1, 0, 0])
        self.assertFalse(self.folder.exists())
        self.fixture.observe_mount.assert_not_called()
        self.fixture.case.add_evidence.assert_called_once_with(
            'crash-release', dict(signal=9, closed_ack=False, mounted=False, processes=0))

    def test_busy_or_changed_cached_mount_keeps_the_original_journal(self):
        self.release.return_value = errno.EBUSY
        with self.assertRaisesRegex(ValueError, 'cached'):
            recovery.release_interrupted_worker(*self.args)
        self.assertTrue((self.folder / 'session.json').is_file())
        self.fixture.observe_mount.assert_not_called()

    def test_changed_source_wrong_fsid_or_uncertain_exit_prevents_unmount(self):
        for record, name in ((self.session | dict(mount_identity='freebsd-fsid:{}'), 'session'),
                             (self.session | dict(source='/other'), 'session'),
                             (self.result | dict(signal=None), 'backend-result'),
                             (self.result | dict(closed_ack=True), 'backend-result')):
            atomic_json(self.folder / (name + '.json'), record)
            with self.subTest(record=record), self.assertRaises(ValueError):
                recovery.release_interrupted_worker(*self.args)
            atomic_json(self.folder / (name + '.json'), self.result if name == 'backend-result' else self.session)
        self.fixture.probe.process.return_value = {'pid': 222}
        with self.assertRaises(ValueError):
            recovery.release_interrupted_worker(*self.args)
        self.release.assert_not_called()

    def test_replaced_plain_directory_keeps_the_session(self):
        self.fixture.point.rename(self.root / 'former')
        self.fixture.point.mkdir(mode=0o700)
        with self.assertRaisesRegex(ValueError, 'directory'):
            recovery.release_interrupted_worker(*self.args)
        self.assertTrue((self.folder / 'backend-result.json').is_file())
