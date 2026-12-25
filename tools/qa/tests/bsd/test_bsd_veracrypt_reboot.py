import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.bsd.bsd_veracrypt_keyfile import admit_bsd_veracrypt_case
from lurker_lab.suites.bsd import bsd_veracrypt_reboot as reboot
from lurker_lab.suites.bsd.bsd_veracrypt_reboot import (
    bsd_veracrypt_reboot_recipe, confirmed_round_handoff, reboot_inventory_matches,
)
from lurker_lab.suites.planning.qualification_scope import reboot_scope_keys
from .test_bsd_veracrypt_keyfile import vault_resources


class BSDVeraCryptRebootTests(unittest.TestCase):
    def test_openbsd_checkpoint_uses_a_mountpoint_that_survives_boot(self):
        home = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        lifecycle = Mock()
        lifecycle.identity.system = 'OpenBSD'
        lifecycle.identity.uid = os.getuid()
        vault_resources(lifecycle.case, home, bsd_veracrypt_reboot_recipe("openbsd"))
        lifecycle.case.resources.grant(['tmp'])
        lifecycle.open_phase.return_value = ('mounted', 'ufs2')
        with (patch('lurker_lab.suites.openbsd.openbsd_mount.TEST_ROOT', str(home)),
              patch.object(reboot, 'prepare_storage_case_inputs', return_value=home),
              patch.object(reboot, 'load_payload_inputs'),
              patch.object(reboot, 'verify_bsd_vault_payload')):
            with self.assertRaises(reboot.RebootCasePending) as waiting:
                reboot.prepare_reboot(lifecycle, home)
            request = waiting.exception.request
            self.assertTrue((home / 'tmp' / 'reboot-credential').is_file())
            self.assertFalse((home / 'reboot-credential').exists())
            point = Path(request['mountpoint'])
            self.addCleanup(point.parent.rmdir)
            self.addCleanup(point.rmdir)
            self.assertEqual(point.parent.parent, home)
            lifecycle.inventory.side_effect = RuntimeError('checkpoint accepted')
            with self.assertRaisesRegex(RuntimeError, 'checkpoint accepted'):
                reboot.verify_after_reboot(lifecycle, request)

    def test_later_file_reboot_accepts_only_the_confirmed_round_boot(self):
        identity = SimpleNamespace(host_id='openbsd', system='OpenBSD', uid=1401,
                                   sudo='/usr/local/bin/sudo', machine='machine', boot='second')
        owner = {'host_id': 'openbsd', 'uid': 1401, 'machine': 'machine', 'boot': 'first'}
        recipe = bsd_veracrypt_reboot_recipe('openbsd')
        case = SimpleNamespace(recipe=recipe, planned={'key': recipe['key']},
                               retained=[], status='PASS', guard=Mock())
        admission = 'lurker_lab.suites.bsd.bsd_veracrypt_keyfile'
        with (patch(admission + '.platform.system', return_value='OpenBSD'),
              patch(admission + '.os.getuid', return_value=1401),
              patch(admission + '.os.geteuid', return_value=1401)):
            for history in ((), ('second',), ('first', 'third'), ('first', 'first', 'second')):
                with self.subTest(history=history), self.assertRaises(ValueError):
                    admit_bsd_veracrypt_case(
                        case, identity, owner, recipe,
                        confirmed_handoff=confirmed_round_handoff(owner, identity, history),
                    )
            admit_bsd_veracrypt_case(
                case, identity, owner, recipe,
                confirmed_handoff=confirmed_round_handoff(owner, identity, ('first', 'second')),
            )
        case.guard.assert_called_once_with()

    def test_freezes_a_reboot_between_append_and_readback_on_each_bsd(self):
        for host in ('freebsd', 'openbsd', 'dragonflybsd'):
            with self.subTest(host=host):
                recipe = bsd_veracrypt_reboot_recipe(host)
                self.assertIn(recipe['key'], reboot_scope_keys(host))
                checks = [row['id'] for row in recipe['assertions']]
                after_append = checks.index('append-volume-before-reboot')
                self.assertEqual(checks[after_append:after_append + 5], [
                    'append-volume-before-reboot', 'normal-reboot-confirmed', 'reboot-installed-artifact-match',
                    'original-reboot-resources-released', 'verify-terminal-protocol',
                ])
                self.assertNotIn('append-close-exit', checks)
                self.assertIn('verify-released', checks)

    def test_freebsd_requires_the_same_named_providers_after_reboot(self):
        def inventory(identifier, name):
            xml = (f'<mesh><class><name>MD</name><geom><provider id="{identifier}"><name>{name}</name>'
                   '<mediasize>512</mediasize><sectorsize>512</sectorsize></provider></geom></class></mesh>')
            return {'valid': True, 'mounts': [], 'geom': {'xml': xml}}

        original = inventory('0x001', 'disk0')
        self.assertTrue(reboot_inventory_matches('FreeBSD', original, inventory('0x002', 'disk0')))
        self.assertFalse(reboot_inventory_matches('FreeBSD', original, inventory('0x002', 'md0')))
