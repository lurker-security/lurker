import json
from pathlib import Path
import tempfile
import unittest

from stock_debian import cloud_transport


class StockCloudTransportControls(unittest.TestCase):
    def test_gentoo_dhcp_matches_the_assigned_mac_without_an_interface_rename(self):
        with tempfile.TemporaryDirectory() as directory:
            files, boot = cloud_transport('gentoo', '52:54:00:11:01:20', directory)
            self.assertEqual(files, [Path(directory)/'network-config'])
            value = json.loads(files[0].read_text())
            self.assertEqual(value['version'], 2)
            self.assertEqual(value['ethernets']['primary']['match'], {'macaddress': '52:54:00:11:01:20'})
            self.assertTrue(value['ethernets']['primary']['dhcp4'])
            self.assertNotIn('set-name', value['ethernets']['primary'])
            self.assertEqual(boot, ['--sysinfo', 'system.serial=ds=nocloud'])

    def test_bad_mac_or_existing_seed_does_not_replace_transport_configuration(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'network-config'
            with self.assertRaises(ValueError):
                cloud_transport('gentoo', '52:54:00:11:01:20,unbound=setting', directory)
            self.assertFalse(path.exists())
            path.write_bytes(b'original seed bytes')
            with self.assertRaises(FileExistsError):
                cloud_transport('gentoo', '52:54:00:11:01:20', directory)
            self.assertEqual(path.read_bytes(), b'original seed bytes')

    def test_other_stock_profiles_keep_their_native_seed_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            for profile in ('debian', 'archlinux', 'ubuntu', 'fedora', 'opensuse', 'freebsd'):
                self.assertEqual(cloud_transport(profile, '52:54:00:11:01:20', directory), ([], []))
            self.assertEqual(list(Path(directory).iterdir()), [])
