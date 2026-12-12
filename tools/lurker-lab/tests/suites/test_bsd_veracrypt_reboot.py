import unittest

from lurker_lab.suites.bsd_veracrypt_reboot import bsd_veracrypt_reboot_recipe, reboot_inventory_matches
from lurker_lab.suites.qualification_scope import reboot_scope_keys


class BSDVeraCryptRebootTests(unittest.TestCase):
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
