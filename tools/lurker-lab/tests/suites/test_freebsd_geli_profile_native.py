"""Assigned FreeBSD VM fixture generation; no installed Lurker acceptance."""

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
from lurker_lab.suites.freebsd.freebsd_geli_control import administrator_geli_profile_control_source
from lurker_lab.common.checks.native_probe import native_query
from lurker_lab.suites.packages.pkg_program import administrator_python


@unittest.skipUnless(platform.system() == 'FreeBSD' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned FreeBSD VM with its stock GELI module loaded is required')
class NativeGeliProfileControls(unittest.TestCase):
    def test_native_initializer_profile_corruption_refusal_and_original_resource_release(self):
        identity = Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.system, identity.uid), ('FreeBSD', os.getuid()))
        operation = 'geli-profile-control-' + uuid.uuid4().hex
        journal = Path.cwd() / operation
        journal.mkdir(mode=0o700)
        counter = 0
        uncertain = False
        def command(argv):
            nonlocal counter, uncertain
            counter += 1
            try:
                result = native_query(journal, 'native-' + str(counter), argv, timeout=180, limit=65536)
            except BaseException:
                uncertain = True
                raise
            return SimpleNamespace(returncode=result['exit'], stdout=Path(result['stdout']['path']).read_bytes(),
                                   stderr=Path(result['stderr']['path']).read_bytes())
        class Transport:
            def run(self, argv):
                result = command(argv)
                if result.returncode:
                    raise RuntimeError('native GELI control lock operation failed')
                return result
        lock = HostLock(Transport(), identity, uuid.uuid4().hex, operation)
        owner = lock.acquire()
        atomic_json(journal / 'owner.json', owner)
        value = None
        try:
            request = journal / 'request.json'
            atomic_json(request, {'schema': 1, 'lock': owner})
            result = command(['/bin/sh', '-c', 'request=$1; shift; exec "$@" < "$request"', 'geli-profile-control', str(request),
                              identity.sudo, '-n', administrator_python(), '-I', '-S', '-B', '-c',
                              administrator_geli_profile_control_source()])
            self.assertEqual((result.returncode, result.stderr), (0, b''))
            value = json.loads(result.stdout)
            atomic_json(journal / 'response.json', value)
            self.assertEqual((value['scope'], value['product_qualification']), ('native-freebsd-geli-profile-control', False))
            self.assertEqual(value['status'], 'PASS', value)
            self.assertEqual((value['init']['exit'], value['init']['stdin_closed'], value['init']['output']), (0, True, 'discard'))
            self.assertEqual((value['attach']['exit'], value['attach']['stdin_closed'], value['attach']['output']), (0, True, 'discard'))
            self.assertEqual((value['profile']['flags'], value['profile']['iterations']), (0x200, 600000))
            self.assertEqual(value['md_identity']['identity_authority'], 'geom-md-vnode-ident')
            self.assertEqual(value['md_identity']['bytes'], 536870912)
            self.assertGreater(value['md_identity']['source_inode'], 0)
            self.assertEqual(value['geli_identity']['consumer'], value['md_identity']['unit'])
            self.assertEqual((value['geli_identity']['bytes'], value['geli_identity']['readonly']), (536866816, False))
            self.assertEqual((value['ufs2_identity']['filesystem'], value['ufs2_identity']['bytes']), ('ufs2', 536866816))
            self.assertGreater(int(value['ufs2_identity']['filesystem_id'], 16), 0)
            self.assertTrue(all(value.get(name) is True for name in
                                ('changed_checksum_refused', 'geli_detached', 'md_detached', 'image_removed', 'inventory_restored', 'clean')))
        finally:
            clean = not uncertain and value is not None and value.get('clean') is True
            if clean:
                lock.release()
                self.assertIsNone(lock.inspect())
            atomic_json(journal / ('completion.json' if clean else 'retained.json'),
                        {'schema': 1, 'scope': 'native-geli-profile-script-check', 'clean': clean, 'lock': owner})
