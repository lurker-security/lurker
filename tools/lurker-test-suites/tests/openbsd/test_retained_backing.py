"""Replay the interrupted V02 retirement on private files with fake native inventories."""

from hashlib import sha256
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import atomic_json
from lurker_lab.suites.directories.retained_backing import backing_retry, verify_retirement_grant
from lurker_lab.suites.openbsd import openbsd_plain_ffs as fixture


class BackingRetry(unittest.TestCase):
    def setUp(self):
        self.owner = dict(host_id='opensuse', uid=1200, token='token', boot='boot')
        key = 'opensuse/V02/cryfs/ntfs/backing/file-backed-dir/mixed/cli/passphrase/none/default'
        self.target = SimpleNamespace(owner=self.owner, identity=SimpleNamespace(sudo='/usr/bin/sudo'),
                                      grants=[dict(key=key, recipe_sha256='recipe')],
                                      recipes={'recipe': dict(operation='linux-directory-lifecycle',
                                                              cleanup='release-owned-storage')},
                                      request=dict(python='python', tools_path='tools', tools_sha256='test'))
        transaction = sha256(('token' + key).encode()).hexdigest()[:32]
        root = f'/srv/build/lurker/protected/lab/plain-ntfs/{transaction}'
        self.case = dict(key=key, cleanup='retained', reason='assertion', artifact_sha256='sha',
                         steps=[dict(id='verify-detached', status='PASS'), dict(id='plain-ntfs-retired', status='FAIL')])
        self.loop = dict(boot='boot', autoclear=True, image=root + '/journal/backing.img', loop='/dev/loop4')
        ready = dict(transaction=transaction, status='ready', directory=dict(path=root + '/backing/data'),
                     backing=dict(loop=self.loop, filesystem=dict(filesystem='ntfs'),
                                  mount=dict(mountpoint=root + '/backing', source='/dev/loop4', filesystem='fuseblk')))
        self.evidence = {
            'preferences-prepare-backing-observation': ready, 'verify-backing-before-close-observation': ready,
            'preferences-storage-before': dict(valid=True), 'native-ntfs': dict(driver='ntfs-3g'),
            'cleanup-preferences-retire-backing-command': dict(status='completed', retained=False, exit=1,
                                                               argv=['/usr/bin/sudo', '-n', '--', '/usr/bin/python3.13']),
            'preferences-retire-backing-observation': dict(schema=1, status='refused',
                                                          problem='native encrypted source is still attached to a kernel loop'),
            'retained-resources': dict(resources=[dict(kind='opensuse-preferences-backing', reason='protocol',
                                                       transaction=transaction)]),
            'package-probe-observation': dict(candidate_processes=[])}

    def inputs(self):
        return backing_retry(self.target, self.case, lambda code, label: self.evidence[label], 'sha')

    def test_only_after_verified_close(self):
        _, request, _ = self.inputs()
        self.assertEqual(request['action'], 'resume-ntfs')
        with patch('lurker_lab.suites.directories.retained_backing.run') as run:
            verify_retirement_grant(self.target, request)
            compile(run.call_args.args[2], '<grant>', 'exec')
        for obj, change in ((self.loop, dict(autoclear=False)), (self.loop, dict(boot='other')),
                            (self.case['steps'][0], dict(status='FAIL')),
                            (self.evidence['package-probe-observation'], dict(candidate_processes=[9])),
                            (self.evidence['native-ntfs'], dict(driver='ntfs3')),
                            (self.evidence['preferences-retire-backing-observation'], dict(problem='other'))):
            with self.subTest(change=change), patch.dict(obj, change), self.assertRaises(ValueError):
                self.inputs()


class ResumeFFS(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.tx = 'a' * 32
        self.prefix = self.base / self.tx
        self.journal = self.prefix / 'journal'
        self.backing = self.prefix / 'backing'
        self.point = self.prefix / 'payload/mount'
        self.image = self.journal / 'plain.img'
        for path in (self.journal, self.backing, self.point):
            path.mkdir(mode=0o700, parents=True)
        self.image.write_bytes(b'fixture')
        source = fixture.storage_source_record(self.image.lstat())
        owner = dict(uid=self.image.lstat().st_uid, host_id='openbsd')
        claim = dict(lock=owner, transaction=self.tx, source_parent=str(self.journal), source=source, unit='vnd0',
                     image=str(self.image), mountpoint=str(self.backing), underlay=fixture.mount_root_metadata(self.backing.lstat()))
        ready = dict(transaction=self.tx, payload=dict(path=str(self.point.parent), **fixture.mount_root_metadata(
            self.point.parent.lstat())), backing=dict(vnode=dict(unit='vnd0', source_inode=source['inode'],
                                                                  source_device=source['device'])))
        atomic_json(self.journal / 'claim.json', claim)
        atomic_json(self.journal / 'ready.json', ready)
        self.request = dict(schema=1, action='resume-ufs2', transaction=self.tx, lock=owner,
                            original=ready, underlay=fixture.mount_root_metadata(self.point.lstat()))
        self.mounts = 'root on / type ffs (local)\n'
        self.vnode = 'vnd0: not in use\n'
        self.enterContext(patch('platform.system', return_value='OpenBSD'))
        self.enterContext(patch('platform.machine', return_value='amd64'))
        self.enterContext(patch.multiple(fixture, OPENBSD_PLAIN_FFS_BASE=str(self.base), guard_owner=lambda owner: owner,
                                         root_directory=lambda p: p, root_path=lambda p, *args, **kw: p,
                                         openbsd_fixture_queries=lambda folder: self.read, save_record=atomic_json))
        self.scan = self.enterContext(patch.object(fixture, 'openbsd_crypto_released',
                                                  return_value={'process_references': 0}))

    def read(self, argv):
        values = {('/sbin/mount',): self.mounts, ('/sbin/vnconfig', '-l', 'vnd0'): self.vnode}
        return dict(exit=0, stderr='', stdout=values[tuple(argv)])

    def test_retries_only_the_scan(self):
        self.scan.side_effect = ValueError('unknown map')
        with self.assertRaisesRegex(ValueError, 'unknown map'):
            fixture.openbsd_plain_ffs_operation(self.request)
        self.assertTrue(self.image.exists())
        self.scan.side_effect = None
        proof = fixture.openbsd_plain_ffs_operation(self.request)
        self.assertEqual(proof['status'], 'retired')
        self.assertFalse(self.image.exists())
        self.assertEqual(proof, fixture.openbsd_plain_ffs_operation(self.request))
        self.assertEqual(self.scan.call_count, 2)

    def test_reject_remount_reuse_or_changed_underlay(self):
        for attr, value in (('mounts', self.mounts + f'/dev/vnd0a on {self.backing} type ffs (local)\n'),
                            ('vnode', 'vnd0: active\n')):
            with patch.object(self, attr, value), self.assertRaises(ValueError):
                fixture.openbsd_plain_ffs_operation(self.request)
        for change in (dict(original={}), dict(underlay={})):
            with self.assertRaises(ValueError):
                fixture.openbsd_plain_ffs_operation(self.request | change)
        self.assertTrue(self.image.exists())
        self.scan.assert_not_called()
