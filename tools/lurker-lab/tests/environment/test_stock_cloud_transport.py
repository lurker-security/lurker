from argparse import Namespace
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from stock_debian import cloud_transport, create, seed_disk


class StockCloudTransportControls(unittest.TestCase):
    def test_guest_directory_allows_hypervisor_traversal_under_private_umask(self):
        with tempfile.TemporaryDirectory() as directory:
            parent = Path(directory)
            image = parent / 'base.qcow2'
            image.touch()
            root = parent / 'guest'
            args = Namespace(root=root, image=image, address='192.0.2.10', mac='52:54:00:11:01:20',
                             dns=[], profile='freebsd', uri='qemu:///system', network='test',
                             boot_firmware=None, group='kvm')
            network = '<network><ip><dhcp><host mac="52:54:00:11:01:20" ip="192.0.2.10"/></dhcp></ip></network>'
            previous = os.umask(0o077)
            try:
                with (patch('stock_debian.shutil.which', return_value='/bin/tool'),
                      patch('stock_debian.virsh', side_effect=[network, '']),
                      patch('stock_debian.grp.getgrnam', side_effect=LookupError('no fixture group')),
                      self.assertRaisesRegex(LookupError, 'no fixture group')):
                    create(args)
            finally:
                os.umask(previous)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o711)

    def test_gentoo_dhcp_matches_the_assigned_mac_without_an_interface_rename(self):
        with tempfile.TemporaryDirectory() as directory:
            files = cloud_transport('gentoo', '52:54:00:11:01:20', directory)
            self.assertEqual(files, [Path(directory)/'network-config'])
            value = json.loads(files[0].read_text())
            self.assertEqual(value['version'], 2)
            self.assertEqual(value['ethernets']['ens3']['match'], {'macaddress': '52:54:00:11:01:20'})
            self.assertTrue(value['ethernets']['ens3']['dhcp4'])
            self.assertNotIn('set-name', value['ethernets']['ens3'])
            self.assertEqual(seed_disk('gentoo', '/private/seed.iso'), 'path=/private/seed.iso,format=raw,bus=virtio,readonly=on')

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

    def test_explicit_dns_replaces_only_dhcp_dns_and_keeps_dhcp_addressing(self):
        with tempfile.TemporaryDirectory() as directory:
            files = cloud_transport('gentoo', '52:54:00:11:01:20', directory,
                                    ['1.1.1.1', '2606:4700:4700:0:0:0:0:1111'])
            primary = json.loads(files[0].read_text())['ethernets']['ens3']
            self.assertTrue(primary['dhcp4'])
            self.assertEqual(primary['nameservers']['addresses'], ['1.1.1.1', '2606:4700:4700::1111'])
            self.assertEqual(primary['dhcp4-overrides'], {'use-dns': False})
            self.assertNotIn('dnssec', primary)

    def test_invalid_or_unsupported_dns_does_not_write_a_seed(self):
        with tempfile.TemporaryDirectory() as directory:
            for profile, servers in [('gentoo', ['dns.example']), ('debian', ['1.1.1.1'])]:
                with self.subTest(profile=profile), self.assertRaises(ValueError):
                    cloud_transport(profile, '52:54:00:11:01:20', directory, servers)
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_other_stock_profiles_keep_their_native_seed_contract(self):
        with tempfile.TemporaryDirectory() as directory:
            for profile in ('debian', 'archlinux', 'ubuntu', 'fedora', 'opensuse', 'freebsd'):
                self.assertEqual(cloud_transport(profile, '52:54:00:11:01:20', directory), [])
                self.assertEqual(seed_disk(profile, '/private/seed.iso'), 'path=/private/seed.iso,device=cdrom')
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_seed_path_cannot_inject_other_libvirt_disk_options(self):
        for path in ('/private/seed.iso,readonly=off', '/private/seed\nextra.iso'):
            with self.subTest(path=path), self.assertRaises(ValueError):
                seed_disk('gentoo', path)
