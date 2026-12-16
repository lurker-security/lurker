import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_luks2_profile import decode_luks2_copy,project_luks2_profile,read_luks2_profile


def fixture_metadata():
    encoded=lambda value:base64.b64encode(value).decode('ascii')
    return {'keyslots':{'0':{'type':'luks2','key_size':64,
            'area':{'type':'raw','offset':'32768','size':'258048','encryption':'aes-xts-plain64','key_size':64},
            'af':{'type':'luks1','stripes':4000,'hash':'sha256'},
            'kdf':{'type':'argon2id','time':6,'memory':1048576,'cpus':4,'salt':encoded(b'p'*32)}}},
            'tokens':{},'segments':{'0':{'type':'crypt','offset':'16777216','iv_tweak':'0',
            'size':'dynamic','encryption':'aes-xts-plain64','sector_size':4096}},
            'digests':{'0':{'type':'pbkdf2','keyslots':['0'],'segments':['0'],'hash':'sha256','iterations':120000,
                           'salt':encoded(b's'*32),'digest':encoded(b'v'*32)}},
            'config':{'json_size':'12288','keyslots_size':'16744448'}}


def fixture_copy(metadata,offset=0,algorithm='sha256',sequence=3):
    packet=bytearray(16384);packet[:6]=b'LUKS\xba\xbe' if offset==0 else b'SKUL\xba\xbe'
    struct.pack_into('>HQQ',packet,6,2,len(packet),sequence)
    packet[72:72+len(algorithm)]=algorithm.encode('ascii')
    packet[104:168]=(b'P' if offset==0 else b'S')*64
    packet[168:204]=b'12345678-9abc-def0-1234-56789abcdef0';struct.pack_into('>Q',packet,256,offset)
    raw=json.dumps(metadata).encode() if not isinstance(metadata,bytes) else metadata
    packet[4096:4096+len(raw)]=raw
    checksum=hashlib.new(algorithm,packet).digest();packet[448:448+len(checksum)]=checksum
    return bytes(packet)


class Luks2ProfileControls(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.path=Path(temporary.name)/'image';self.metadata=fixture_metadata()
        self.descriptor=os.open(self.path,os.O_RDWR|os.O_CREAT|os.O_EXCL,0o600);self.addCleanup(os.close,self.descriptor)
        os.ftruncate(self.descriptor,536870912)

    def write(self,metadata=None,**kwargs):
        value=self.metadata if metadata is None else metadata
        os.pwrite(self.descriptor,fixture_copy(value,**kwargs),0)
        os.pwrite(self.descriptor,fixture_copy(value,16384,**kwargs),16384)

    def test_both_native_checksum_algorithms_project_only_public_profile_facts(self):
        for algorithm in ('sha256','sha512'):
            self.write(algorithm=algorithm);result=read_luks2_profile(self.descriptor)
            self.assertEqual((result['cipher'],result['key_bits'],result['kdf']),('aes-xts-plain64',512,'argon2id'))
            self.assertEqual((result['metadata_copies'],result['metadata_checksums_valid']),(2,True))
            self.assertFalse(result['invocation_policy_proven'])
            serialized=json.dumps(result)
            for private in ('salt','digest','verifier','private-',self.metadata['keyslots']['0']['kdf']['salt']):
                self.assertNotIn(private,serialized)

    def test_calibrated_costs_and_both_native_sector_sizes_are_observed_without_inventing_target_proof(self):
        for memory,cpus,sector in ((65536,1,512),(1048576,4,4096),(32,4,512)):
            self.metadata['keyslots']['0']['kdf'].update(memory=memory,cpus=cpus)
            self.metadata['segments']['0']['sector_size']=sector;self.write()
            result=read_luks2_profile(self.descriptor)
            self.assertEqual((result['argon2_memory_kib'],result['argon2_cpus'],result['sector_bytes']),(memory,cpus,sector))

    def test_explicit_serpent_and_twofish_require_their_native_cipher_and_geometry(self):
        for cipher, memory, sector in (('serpent', 2097152, 512), ('twofish', 1048576, 4096)):
            metadata = fixture_metadata()
            slot, segment = metadata['keyslots']['0'], metadata['segments']['0']
            encryption = cipher + '-xts-plain64'
            slot['area']['encryption'] = segment['encryption'] = encryption
            slot['kdf']['memory'], segment['sector_size'] = memory, sector
            self.write(metadata)
            result = read_luks2_profile(self.descriptor, cipher=cipher)
            self.assertEqual((result['cipher'], result['argon2_memory_kib'], result['sector_bytes']), (encryption, memory, sector))
            with self.assertRaises(ValueError):
                read_luks2_profile(self.descriptor)
            slot['kdf']['memory'] += 1
            self.write(metadata)
            with self.assertRaises(ValueError):
                read_luks2_profile(self.descriptor, cipher=cipher)
            slot['kdf']['memory'] = memory
            slot['area']['encryption'] = 'aes-xts-plain64'
            self.write(metadata)
            with self.assertRaises(ValueError):
                read_luks2_profile(self.descriptor, cipher=cipher)
        slot['area']['encryption'] = encryption
        segment['sector_size'] = 512
        self.write(metadata)
        with self.assertRaises(ValueError):
            read_luks2_profile(self.descriptor, cipher='twofish')

    def test_corruption_in_either_copy_and_header_padding_refuse(self):
        for offset in (0,72,104,256,264,448,500,512,4096,16383,16384,16384+448,16384+4096):
            self.write();original=os.pread(self.descriptor,1,offset);os.pwrite(self.descriptor,bytes([original[0]^1]),offset)
            with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)

    def test_valid_but_different_redundant_profile_sequence_and_reused_salt_refuse(self):
        self.write();changed=copy.deepcopy(self.metadata);changed['keyslots']['0']['kdf']['time']+=1
        for secondary in (fixture_copy(changed,16384),fixture_copy(self.metadata,16384,sequence=4)):
            os.pwrite(self.descriptor,secondary,16384)
            with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)
        packet=bytearray(fixture_copy(self.metadata,16384));packet[104:168]=b'P'*64;packet[448:512]=b'\0'*64
        packet[448:480]=hashlib.sha256(packet).digest();os.pwrite(self.descriptor,packet,16384)
        with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)

    def test_nondefault_cipher_kdf_keysize_or_unbound_digest_refuse(self):
        for section,name,value in (('segment','encryption','twofish-xts-plain64'),('segment','type','linear'),
                                    ('segment','sector_size',True),('slot','key_size',32),('slot','priority',0),
                                    ('kdf','type','pbkdf2'),('kdf','time',3),('kdf','time',True),
                                    ('kdf','memory',1048577),('kdf','cpus',5),('digest','segments',[]),
                                    ('digest','keyslots',['1']),('digest','digest','private-invalid-verifier')):
            value_=copy.deepcopy(self.metadata)
            targets={'segment':value_['segments']['0'],'slot':value_['keyslots']['0'],
                     'kdf':value_['keyslots']['0']['kdf'],'digest':value_['digests']['0']}
            targets[section][name]=value;self.write(value_)
            with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)

    def test_extra_slots_tokens_flags_reencryption_and_out_of_bounds_extents_refuse(self):
        changes=[lambda v:v['keyslots'].update({'1':copy.deepcopy(v['keyslots']['0'])}),
                 lambda v:v['tokens'].update({'0':{'type':'external'}}),
                 lambda v:v['config'].update(flags=['allow-discards']),
                 lambda v:v['config'].update(requirements={'mandatory':['online-reencrypt']}),
                 lambda v:v['segments']['0'].update(offset='32768'),
                 lambda v:v['segments']['0'].update(offset='0536870912'),
                 lambda v:v['keyslots']['0']['area'].update(offset='16744448'),
                 lambda v:v['keyslots']['0']['area'].update(size='4096'),
                 lambda v:v['config'].update(json_size='4096')]
        for change in changes:
            value=copy.deepcopy(self.metadata);change(value);self.write(value)
            with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)

    def test_json_duplicate_names_constants_and_deep_objects_have_fixed_private_errors(self):
        for raw in (b'{"private-key":1,"private-key":2}',b'{"private-key":NaN}',b'['*1500+b']'*1500):
            with self.assertRaises(ValueError) as failure:decode_luks2_copy(fixture_copy(raw),0)
            self.assertNotIn('private-key',str(failure.exception))

    def test_changed_original_metadata_during_double_read_and_wrong_source_size_refuse(self):
        self.write();real=os.pread;calls=0
        def changing(fd,size,offset):
            nonlocal calls
            calls+=1
            value=real(fd,size,offset)
            return value[:-1]+b'X' if calls==4 else value
        with patch('os.pread',side_effect=changing):
            with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)
        os.ftruncate(self.descriptor,536870911)
        with self.assertRaises(ValueError):read_luks2_profile(self.descriptor)

    def test_malformed_metadata_types_are_refused_before_projection(self):
        for value in (None,[],{'keyslots':True},self.metadata|{'config':True}):
            with self.assertRaises(ValueError):project_luks2_profile(value,16384,536870912)
