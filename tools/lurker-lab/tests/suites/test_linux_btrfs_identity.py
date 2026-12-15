import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_btrfs_identity import decode_btrfs_identity,linux_btrfs_identity


def packets(**changes):
    values={'maximum':1,'count':1,'fsid':bytes.fromhex('123456789abcdef0123456789abcdef0'),
            'nodesize':16384,'sectorsize':4096,'identifier':1,'uuid':bytes.fromhex('23456789abcdef0123456789abcdef01'),
            'used':8388608,'total':520093696,'device_fsid':b'\0'*16,'path':b'/dev/mapper/owned-image'}|changes
    filesystem=bytearray(1024);device=bytearray(4096)
    struct.pack_into('=QQ16sII',filesystem,0,*(values[n] for n in ('maximum','count','fsid','nodesize','sectorsize')))
    struct.pack_into('=Q16sQQ',device,0,*(values[n] for n in ('identifier','uuid','used','total')))
    device[40:56]=values['device_fsid'];device[3072:3072+len(values['path'])]=values['path']
    return filesystem,device


class LinuxBtrfsIdentityControls(unittest.TestCase):
    def test_native_packets_project_independent_filesystem_and_device_identity(self):
        for path in (b'/dev/mapper/owned-image',b'/dev/dm-0'):
            value=decode_btrfs_identity(*packets(path=path))
            self.assertEqual(value,{'schema':1,'filesystem':'btrfs','filesystem_uuid':'12345678-9abc-def0-1234-56789abcdef0',
                'device_id':1,'device_uuid':'23456789-abcd-ef01-2345-6789abcdef01','device_path':path.decode(),
                'device_bytes':520093696,'bytes_used':8388608,'nodesize':16384,'sectorsize':4096})

    def test_multiple_devices_missing_uuid_wrong_extent_and_seed_device_refuse(self):
        for changes in ({'maximum':2},{'count':2},{'identifier':2},{'fsid':b'\0'*16},{'uuid':b'\0'*16},
                        {'device_fsid':b'x'*16},{'sectorsize':512},{'nodesize':2048},
                        {'nodesize':4096,'sectorsize':8192},{'total':520093695},{'used':536870912}):
            with self.assertRaises(ValueError):decode_btrfs_identity(*packets(**changes))
        fsid=bytes.fromhex('123456789abcdef0123456789abcdef0')
        self.assertEqual(decode_btrfs_identity(*packets(device_fsid=fsid))['device_id'],1)

    def test_foreign_device_paths_and_unterminated_or_malformed_native_buffers_refuse(self):
        for path in (b'/dev/loop0',b'/dev/sda',b'/dev/dm-0/partition',b'/dev/mapper/../other',
                     b'/dev/mapper/name\n',b'/dev/mapper/\xff'):
            with self.assertRaises(ValueError):decode_btrfs_identity(*packets(path=path))
        filesystem,device=packets();device[3072:]=b'x'*1024
        with self.assertRaises(ValueError):decode_btrfs_identity(filesystem,device)
        for left,right in ((filesystem[:-1],device),(filesystem,device[:-1]),(memoryview(filesystem),device)):
            with self.assertRaises(ValueError):decode_btrfs_identity(left,right)

    def test_plain_backing_requires_the_original_whole_loop_node(self):
        loop = '/dev/loop19'
        self.assertEqual(decode_btrfs_identity(*packets(path=loop.encode()), expected_loop=loop)['device_path'], loop)
        for path in ('/dev/loop20', '/dev/loop19p1', '/dev/mapper/owned-image'):
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, 'assigned whole loop'):
                decode_btrfs_identity(*packets(path=path.encode()), expected_loop=loop)
        with self.assertRaisesRegex(ValueError, 'assigned whole loop'):
            decode_btrfs_identity(*packets(), expected_loop='/dev/mapper/owned-image')

    def test_only_the_two_read_only_zero_initialized_ioctls_are_dispatched(self):
        filesystem,device=packets();calls=[]
        def ioctl(descriptor,operation,buffer,mutate):
            calls.append(operation);self.assertEqual((descriptor,mutate),(91,True))
            if operation==0x8400941f:
                self.assertEqual(buffer,bytes(1024));buffer[:]=filesystem
            elif operation==0xd000941e:
                self.assertEqual(buffer,struct.pack('=Q',1)+bytes(4088));buffer[:]=device
            else:self.fail('unapproved Btrfs ioctl')
        with patch('os.geteuid',return_value=0),patch('platform.system',return_value='Linux'), \
             patch('os.fstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o700)),patch('fcntl.ioctl',side_effect=ioctl):
            self.assertEqual(linux_btrfs_identity(91)['device_id'],1)
        self.assertEqual(calls,[0x8400941f,0xd000941e])

    def test_wrong_runtime_or_non_directory_descriptor_refuses_before_kernel_dispatch(self):
        for uid,system,descriptor,mode in ((1000,'Linux',91,stat.S_IFDIR),(0,'FreeBSD',91,stat.S_IFDIR),
                                          (0,'Linux',True,stat.S_IFDIR),(0,'Linux',2,stat.S_IFDIR),(0,'Linux',91,stat.S_IFREG)):
            with patch('os.geteuid',return_value=uid),patch('platform.system',return_value=system), \
                 patch('os.fstat',return_value=SimpleNamespace(st_mode=mode)),patch('fcntl.ioctl') as query:
                with self.assertRaises(ValueError):linux_btrfs_identity(descriptor)
                query.assert_not_called()
