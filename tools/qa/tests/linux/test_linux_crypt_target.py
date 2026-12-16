import os
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_crypt_target import decode_crypt_status,linux_crypt_target


def mapper():
    return {'name':'owned','uuid':'CRYPT-LUKS2-123456789abcdef0123456789abcdef0-owned',
            'block_device':os.makedev(253,3),'bytes':520093696}


def status_packet(value=None):
    value=mapper() if value is None else value
    packet=bytearray(4096)
    device=(os.minor(value['block_device'])&255)|(os.major(value['block_device'])<<8)|((os.minor(value['block_device'])&~255)<<12)
    struct.pack_into('=IIIIIIiIIIQ',packet,0,4,50,0,353,312,1,2,32,7,0,device)
    for offset,name in ((48,'name'),(176,'uuid')):
        raw=value[name].encode();packet[offset:offset+len(raw)]=raw
    struct.pack_into('=QQiI',packet,312,0,value['bytes']//512,0,48);packet[336:341]=b'crypt'
    return packet


class LinuxCryptTargetControls(unittest.TestCase):
    def test_exact_active_crypt_info_projects_fixed_facts_without_status_text(self):
        result=decode_crypt_status(status_packet(),mapper())
        self.assertEqual(result,{'target':'crypt','target_count':1,'start_sector':0,'length_sectors':1015808,
                         'active':True,'readonly':False,'suspended':False,'event':7,'status_payload_empty':True})

    def test_table_flags_suspended_inactive_truncated_and_wrong_geometry_refuse(self):
        for offset,value in ((0,3),(12,352),(12,4096),(16,304),(20,2),(28,0),(28,33),(28,34),
                             (28,48),(28,96),(28,288),(28,32|(1<<17)),(36,1),(332,0)):
            packet=status_packet();struct.pack_into('=I',packet,offset,value)
            with self.assertRaises(ValueError):decode_crypt_status(packet,mapper())
        for offset,value in ((40,999),(312,1),(320,100)):
            packet=status_packet();struct.pack_into('=Q',packet,offset,value)
            with self.assertRaises(ValueError):decode_crypt_status(packet,mapper())

    def test_linear_target_foreign_uuid_and_any_status_payload_refuse_without_exposing_bytes(self):
        for offset,value in ((48,b'foreign'),(176,b'foreign'),(336,b'linear'),(352,b'private-key-material')):
            packet=status_packet();packet[offset:offset+len(value)]=value
            with self.assertRaises(ValueError) as failure:decode_crypt_status(packet,mapper())
            self.assertNotIn('private-key-material',str(failure.exception))

    def test_one_info_ioctl_has_zero_flags_and_no_table_or_measurement_request(self):
        info=SimpleNamespace(st_mode=stat.S_IFCHR|0o600,st_uid=0,st_gid=0,st_dev=5,st_ino=19,st_rdev=os.makedev(10,236))
        for value in (mapper(), mapper() | {'uuid':'CRYPT-TCRYPT-owned'}):
            with self.subTest(uuid=value['uuid']):
                def ioctl(fd,operation,packet,mutate):
                    self.assertEqual((fd,operation,mutate),(91,0xc138fd0c,True))
                    expected=bytearray(4096);struct.pack_into('=IIIII',expected,0,4,0,0,4096,312);expected[48:53]=b'owned'
                    self.assertEqual(packet,expected);packet[:]=status_packet(value)
                with patch('os.geteuid',return_value=0),patch('platform.system',return_value='Linux'), \
                     patch('lurker_lab.suites.linux.linux_crypt_target.root_path'),patch('os.open',return_value=91), \
                     patch('os.fstat',return_value=info),patch('os.lstat',return_value=info),patch('os.close') as close, \
                     patch('fcntl.ioctl',side_effect=ioctl) as query:
                    self.assertEqual(linux_crypt_target(value)['target'],'crypt')
                    close.assert_called_once_with(91)
                    self.assertEqual(query.call_count,1)

    def test_unassigned_runtime_or_invalid_mapper_refuses_before_control_open(self):
        for uid,system,value in ((1000,'Linux',mapper()),(0,'FreeBSD',mapper()),
                                 (0,'Linux',mapper()|{'name':'../foreign'}),(0,'Linux',mapper()|{'bytes':True})):
            with patch('os.geteuid',return_value=uid),patch('platform.system',return_value=system),patch('os.open') as opening:
                with self.assertRaises(ValueError):linux_crypt_target(value)
                opening.assert_not_called()
