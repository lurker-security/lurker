"""Assigned FreeBSD VM check of the fixed fixture authority; no product credit."""

import json
import os
from pathlib import Path
import platform
from types import SimpleNamespace
import unittest
import uuid

from lurker_lab.common.lock import HostLock
from lurker_lab.common.records import atomic_json
from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.freebsd.freebsd_storage_fixture import administrator_freebsd_fixture_source
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.packages.pkg_program import administrator_python


@unittest.skipUnless(platform.system() == 'FreeBSD' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned FreeBSD VM and original native host identity are required')
class NativeFreeBSDFixtureControls(unittest.TestCase):
    def test_private_prepare_schema_refusal_and_empty_retirement_release_the_original_lock(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system, identity.uid), ('FreeBSD', os.getuid()))
        operation = 'freebsd-fixture-control-' + uuid.uuid4().hex
        journal = Path.cwd() / operation
        journal.mkdir(mode=0o700)
        sequence = 0
        uncertain = False
        def command(argv):
            nonlocal sequence, uncertain
            sequence += 1
            uncertain = True
            value = native_query(journal, 'native-' + str(sequence), argv, timeout=120, limit=32*1024**2)
            uncertain = False
            return SimpleNamespace(returncode=value['exit'], stdout=Path(value['stdout']['path']).read_bytes(),
                                   stderr=Path(value['stderr']['path']).read_bytes())
        class Transport:
            def run(self, argv):
                result = command(argv)
                if result.returncode: raise RuntimeError('original native fixture lock request refused')
                return result
        lock = HostLock(Transport(), identity, uuid.uuid4().hex, operation)
        owner = lock.acquire()
        atomic_json(journal / 'owner.json', owner)
        transaction = uuid.uuid4().hex
        latest = None
        def call(action, *, refused=False, **extra):
            nonlocal uncertain, latest
            request = journal / ('request-' + str(sequence + 1) + '.json')
            atomic_json(request, {'schema': 1, 'lock': owner, 'transaction': transaction, 'action': action} | extra)
            result = command(['/bin/sh', '-c', 'request=$1; shift; exec "$@" < "$request"',
                              'freebsd-fixture-control', str(request), identity.sudo, '-n', administrator_python(),
                              '-I', '-S', '-B', '-c', administrator_freebsd_fixture_source()])
            uncertain = True
            self.assertEqual(result.stderr, b'')
            value = json.loads(result.stdout)
            if refused:
                self.assertEqual((result.returncode, value), (1, {'schema': 1, 'state': 'refused', 'error_type': 'ValueError'}))
            else:
                self.assertEqual(result.returncode, 0, value)
                self.assertEqual(value['claim']['lock'], owner)
                self.assertIsNone(value['state']['pending_action'])
                latest = value
                atomic_json(journal / ('response-' + str(sequence) + '.json'), value)
            uncertain = False
            return value
        clean = False
        try:
            prepared = call('prepare')
            self.assertEqual((prepared['state']['status'], prepared['state']['next_phase']), ('prepared', 0))
            for key in ('source_parent', 'mountpoint'):
                info = Path(prepared['claim'][key]).stat()
                self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o777), (identity.uid, os.getgid(), 0o700))
            self.assertFalse(os.path.lexists(prepared['claim']['image']))
            call('retire', refused=True, force=True)
            self.assertEqual(call('inspect'), prepared)
            retired = call('retire')
            self.assertEqual(retired['state']['status'], 'retired')
            self.assertEqual(call('inspect'), retired)
        finally:
            if not uncertain and latest is not None and latest['state']['status'] == 'prepared':
                call('retire')
            clean = (not uncertain and latest is not None and latest['state']['status'] == 'retired'
                     and all(not os.path.lexists(latest['claim'][name]) for name in ('image', 'source_parent', 'mountpoint')))
            if clean:
                lock.release()
                self.assertIsNone(lock.inspect())
            atomic_json(journal / ('completion.json' if clean else 'retained.json'),
                        {'schema': 1, 'scope': 'native-freebsd-fixture-script-check', 'product_qualification': False,
                         'clean': clean, 'lock': owner})
        self.assertTrue(clean)
