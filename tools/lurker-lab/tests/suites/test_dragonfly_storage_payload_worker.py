import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from lurker_lab.suites import storage_payload_worker as worker
from lurker_lab.suites.storage_payload_profile import DRAGONFLY_CONFIGURED_CLOSE


class DragonFlyStoragePayloadWorkerTests(unittest.TestCase):
    def test_configured_close_payload_rechecks_its_exact_mount_and_original_source_chain(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        transaction = 'e' * 32
        path = '/var/db/lurker-lab/dfly-storage/' + transaction + '/mnt'
        mount = {'system': 'DragonFly', 'mountpoint': path, 'filesystem': 'ufs', 'readonly': False,
                 'root': {'uid': os.getuid(), 'gid': os.getgid(), 'mode': 0o40700}}
        chain = {'system': 'DragonFly', 'mount': mount, 'filesystem': {'filesystem': 'ufs1'}}
        owner = {'uid': os.getuid()}
        manifest = {'profile': DRAGONFLY_CONFIGURED_CLOSE, 'phase': 'write', 'journal': str(directory / 'journal'),
                    'inputs': 'fixture', 'compiler': '/usr/bin/cc', 'sudo': '/usr/local/bin/sudo',
                    'chain_request': {'schema': 1, 'lock': owner, 'transaction': transaction,
                                      'expected_mount': mount, 'mountpoint': path}, 'expected_chain': chain}
        requests = []

        def query(journal, label, argv, **options):
            requests.append((argv[12], json.loads(Path(argv[4]).read_text())))
            output, errors = Path(journal) / (label + '.out'), Path(journal) / (label + '.err')
            output.write_text(json.dumps(chain if argv[12] == 'fixture-program' else mount))
            errors.touch()
            return {'exit': 0, 'stdout': {'path': str(output)}, 'stderr': {'path': str(errors)}}

        def probe(compiled, *, dragonfly_authority):
            self.assertEqual(dragonfly_authority(path), mount)
            with self.assertRaisesRegex(ValueError, 'original fixture mountpoint'):
                dragonfly_authority('/unassigned')
            return MagicMock()

        with (patch.object(worker, 'load_payload_inputs'),
              patch.object(worker, 'freebsd_administrator_python', return_value='/usr/local/bin/python3.12'),
              patch.object(worker, 'administrator_dragonfly_fixture_source', return_value='fixture-program') as source,
              patch.object(worker, 'administrator_dragonfly_mount_source', return_value='mount-program'),
              patch.object(worker.native_probe, 'native_query', side_effect=query),
              patch.object(worker, 'compile_mount_probe', return_value={}),
              patch.object(worker, 'NativeMountProbe', side_effect=probe),
              patch.object(worker, 'MountGuard', return_value=MagicMock()),
              patch.object(worker, 'run_payload_phase', return_value={})):
            result = {}
            worker.run_storage_payload(manifest, result)
        source.assert_called_once_with(configured_close=True)
        expected = {'schema': 1, 'lock': owner, 'transaction': transaction, 'action': 'observe-payload', 'expected_mount': mount}
        self.assertEqual(requests, [('mount-program', {'schema': 1, 'lock': owner, 'transaction': transaction, 'path': path}),
                                    ('fixture-program', expected), ('fixture-program', expected)])
        self.assertEqual(result['status'], 'PASS')
