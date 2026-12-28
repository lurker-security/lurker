"""Kernel-ABI and source-admission controls; synthetic loop descriptors are not qualification."""

import errno
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_loop_identity import (administrator_loop_source,decode_loop_status,
                                                   observe_linux_loop,storage_source_record)


def packet(**changes):
    values={'device':2049,'inode':123,'rdevice':0,'offset':0,'limit':0,'number':8,
            'encryption':0,'key_bytes':0,'flags':4,'name':b'not-public','crypt_name':b'',
            'key':b'','init0':0,'init1':0}|changes
    return struct.pack('=QQQQQIIII64s64s32sQQ',*values.values())


class LinuxLoopIdentityControls(unittest.TestCase):
    def test_kernel_status_projects_only_fixed_numeric_identity_and_access(self):
        result=decode_loop_status(packet())
        self.assertEqual(result,{'device':2049,'inode':123,'offset':0,'size_limit':0,'number':8,
                                 'readonly':False,'autoclear':True,'direct_io':False})
        for flags in (0,1,4,16,21):
            result=decode_loop_status(packet(flags=flags))
            self.assertEqual((result['readonly'],result['autoclear'],result['direct_io']),
                             (bool(flags&1),bool(flags&4),bool(flags&16)))
        self.assertNotIn('not-public',json.dumps(result))

    def test_legacy_loop_encryption_unknown_flags_and_malformed_abi_refuse_without_key_output(self):
        for changes in ({'encryption':1},{'key_bytes':32},{'key':b'private-key-material'},
                        {'flags':8},{'flags':32},{'rdevice':1},{'inode':0},{'device':0}):
            with self.assertRaises(ValueError):decode_loop_status(packet(**changes))
        for data in (packet()[:-1],packet()+b'\0',memoryview(packet()),'not bytes'):
            with self.assertRaises(ValueError):decode_loop_status(data)

    def test_frozen_source_has_no_mutable_sdk_import_subprocess_or_device_mutation(self):
        source=administrator_loop_source();compile(source,'<native-linux-loop>','exec')
        self.assertLess(len(source.encode()),128*1024)
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','ctypes','O_WRONLY','O_RDWR','os.unlink','os.chmod'):
            self.assertNotIn(forbidden,source)

    def test_fixed_program_refuses_bad_packets_without_outputting_request_text_or_creating_files(self):
        with tempfile.TemporaryDirectory() as directory:
            for data in (b'{}',b'{"schema":1,"schema":1}',b'x'*16385):
                result=subprocess.run([sys.executable,'-I','-S','-B','-c',administrator_loop_source()],
                                      input=data,cwd=directory,capture_output=True)
                value=json.loads(result.stdout)
                self.assertEqual((result.returncode,value['state'],value['error']),
                                 (1,'refused','native loop observation refused'))
                self.assertEqual(result.stderr,b'');self.assertEqual(list(Path(directory).iterdir()),[])

    def test_runtime_schema_and_original_lock_are_checked_before_any_source_open(self):
        base={'schema':1,'lock':{},'image':'/owned/image','expected_image':{},'loop':'/dev/loop8'}
        for uid,system,request in ((1000,'Linux',base),(0,'FreeBSD',base),
                                   (0,'Linux',base|{'schema':True}),(0,'Linux',base|{'command':'forbidden'})):
            with patch('os.geteuid',return_value=uid),patch('platform.system',return_value=system), \
                 patch('lurker_lab.suites.linux.linux_loop_identity.open_mount_directory') as opening:
                with self.assertRaises(ValueError):observe_linux_loop(request)
                opening.assert_not_called()
        with patch('os.geteuid',return_value=0),patch('platform.system',return_value='Linux'), \
             patch('lurker_lab.suites.linux.linux_loop_identity.guard_owner',side_effect=ValueError('foreign owner')), \
             patch('lurker_lab.suites.linux.linux_loop_identity.open_mount_directory') as opening:
            with self.assertRaisesRegex(ValueError,'foreign owner'):observe_linux_loop(base)
            opening.assert_not_called()


@unittest.skipUnless(sys.platform.startswith('linux'),'native Linux descriptor and ioctl dispatch are required')
class LinuxLoopDescriptorControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name).resolve();self.image=self.root/'image'
        descriptor=os.open(self.image,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.ftruncate(descriptor,536870912);os.close(descriptor)
        self.expected=storage_source_record(self.image.stat());self.fd=None;self.status={};self.size=536870912;self.ro=0
        self.owner={'uid':os.getuid(),'boot':'native-boot'}
        self.request={'schema':1,'lock':{},'image':str(self.image),'expected_image':self.expected,'loop':'/dev/loop8'}
        real_open,real_fstat,real_lstat=os.open,os.fstat,os.lstat
        self.block=SimpleNamespace(st_mode=stat.S_IFBLK|0o660,st_dev=6,st_ino=91,st_rdev=os.makedev(7,8))
        def opening(path,flags,*args,**kwargs):
            if path=='loop8' and 'dir_fd' in kwargs:
                self.fd=real_open(self.image,os.O_RDONLY);return self.fd
            return real_open(path,flags,*args,**kwargs)
        def ioctl(fd,operation,buffer,mutate):
            self.assertEqual((fd,mutate),(self.fd,True))
            if operation==0x4c05:
                buffer[:]=packet(device=self.expected['device'],inode=self.expected['inode'],**self.status)
            elif operation==0x80081272:buffer[:]=struct.pack('=Q',self.size)
            elif operation==0x125e:buffer[:]=struct.pack('=I',self.ro)
            else:self.fail('unapproved kernel ioctl')
            return 0
        self.enterContext(patch('os.open',side_effect=opening))
        self.enterContext(patch('os.fstat',side_effect=lambda fd:self.block if fd==self.fd else real_fstat(fd)))
        self.enterContext(patch('os.lstat',side_effect=lambda path,*a,**k:self.block if str(path)=='/dev/loop8' else real_lstat(path,*a,**k)))
        self.enterContext(patch('fcntl.ioctl',side_effect=ioctl))
        self.enterContext(patch('os.geteuid',return_value=0))
        self.guard=self.enterContext(patch('lurker_lab.suites.linux.linux_loop_identity.guard_owner',return_value=self.owner))

    def test_original_held_image_matches_both_kernel_snapshots_and_the_current_path(self):
        result=observe_linux_loop(self.request)
        self.assertEqual((result['image'],result['source'],result['loop'],result['bytes']),
                         (str(self.image),self.expected,'/dev/loop8',536870912))
        self.assertEqual((result['device'],result['inode']),
                         (self.expected['device'],self.expected['inode']))
        self.assertEqual((result['readonly'],result['autoclear']),(False,True))
        self.assertEqual(self.guard.call_count,2)

    def test_only_retirement_accepts_a_stably_unbound_loop(self):
        for code in (errno.ENXIO, errno.ENODEV):
            with patch('fcntl.ioctl', side_effect=OSError(code, 'unbound')) as ioctl:
                with self.assertRaises(OSError):
                    observe_linux_loop(self.request)
                ioctl.reset_mock()
                self.assertIsNone(observe_linux_loop(self.request, allow_unbound=True))
                self.assertEqual([call.args[1] for call in ioctl.call_args_list], [0x4c05, 0x4c05])
        with patch('fcntl.ioctl', side_effect=OSError(errno.EIO, 'unavailable')), self.assertRaises(OSError):
            observe_linux_loop(self.request, allow_unbound=True)
        with patch('fcntl.ioctl', side_effect=[OSError(errno.ENXIO, 'unbound'), 0]), self.assertRaises(ValueError):
            observe_linux_loop(self.request, allow_unbound=True)

    def test_missing_loop_node_also_requires_absence_from_the_kernel_inventory(self):
        opening, lookup = os.open, os.lstat
        def missing_loop(path, *args, **kwargs):
            if path == 'loop8':
                raise FileNotFoundError(path)
            return opening(path, *args, **kwargs)

        def missing_entry(path, *args, **kwargs):
            if path == Path('/sys/class/block/loop8'):
                raise FileNotFoundError(path)
            return lookup(path, *args, **kwargs)

        with patch('os.open', side_effect=missing_loop):
            with patch('os.lstat', return_value=self.block), self.assertRaises(FileNotFoundError):
                observe_linux_loop(self.request, allow_unbound=True)
            with patch('os.lstat', side_effect=missing_entry):
                with self.assertRaises(FileNotFoundError):
                    observe_linux_loop(self.request)
                self.assertIsNone(observe_linux_loop(self.request, allow_unbound=True))

    def test_foreign_backing_inode_geometry_and_kernel_access_conflicts_refuse(self):
        for changes in ({'offset':512},{'limit':1024},{'number':9}):
            self.status=changes
            with self.assertRaises(ValueError):observe_linux_loop(self.request)
        self.status={};self.size-=512
        with self.assertRaises(ValueError):observe_linux_loop(self.request)
        self.size=536870912;self.ro=1
        with self.assertRaises(ValueError):observe_linux_loop(self.request)
        self.ro=0;self.expected=self.expected|{'inode':self.expected['inode']+1}
        with self.assertRaises(ValueError):observe_linux_loop(self.request)

    def test_replaced_or_multiple_link_source_and_unsafe_file_mode_refuse(self):
        for name,value in (('uid',os.getuid()+1),('mode',stat.S_IFREG|0o644),('bytes',1),('links',2),('inode',True)):
            with self.assertRaises(ValueError):
                observe_linux_loop(self.request|{'expected_image':self.expected|{name:value}})
        self.image.rename(self.root/'original');self.image.write_bytes(b'replacement')
        with self.assertRaises(ValueError):observe_linux_loop(self.request)

    def test_symlink_source_or_parent_and_noncanonical_loop_names_refuse(self):
        alias=self.root/'alias';alias.symlink_to(self.image)
        with self.assertRaises(OSError):observe_linux_loop(self.request|{'image':str(alias)})
        parent=self.root/'parent';parent.symlink_to(self.root,target_is_directory=True)
        with self.assertRaises(OSError):observe_linux_loop(self.request|{'image':str(parent/'image')})
        for loop in ('/dev/loop08','/dev/loop8p1','/dev/mapper/loop8','/dev/loop-8','/dev/loop10000000'):
            with self.assertRaises(ValueError):observe_linux_loop(self.request|{'loop':loop})

    def test_source_replacement_between_kernel_observations_is_rejected(self):
        def changed(_):
            if self.guard.call_count==2:
                self.image.rename(self.root/'original');self.image.write_bytes(b'replaced')
            return self.owner
        self.guard.side_effect=changed
        with self.assertRaises(ValueError):observe_linux_loop(self.request)

    def test_only_the_explicit_mounted_policy_permits_payload_timestamp_updates(self):
        def payload_write(_):
            if self.guard.call_count%2==0:
                descriptor=os.open(self.image,os.O_WRONLY)
                try:os.pwrite(descriptor,b'payload',32*1024*1024)
                finally:os.close(descriptor)
                info=self.image.stat();os.utime(self.image,ns=(info.st_atime_ns,info.st_mtime_ns+1000000000))
            return self.owner
        self.guard.side_effect=payload_write
        with self.assertRaises(ValueError):observe_linux_loop(self.request)
        self.assertEqual(observe_linux_loop(self.request,live_payload=True)['source'],self.expected)
        with self.assertRaises(ValueError):observe_linux_loop(self.request,live_payload=1)
