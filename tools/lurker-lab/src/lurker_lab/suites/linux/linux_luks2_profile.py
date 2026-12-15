"""Read fresh LUKS2 profile metadata without exposing salts or verifiers."""

from lurker_lab.suites.bundles import load_json


def decode_luks2_copy(packet, offset):
    import hashlib
    import hmac
    import struct
    import uuid
    if (type(packet) is not bytes or len(packet)<16384 or len(packet)>4194304
            or len(packet)&(len(packet)-1) or type(offset) is not int or offset not in {0,len(packet)}):
        raise ValueError('LUKS2 metadata copy has invalid bounded geometry')
    magic=b'LUKS\xba\xbe' if offset==0 else b'SKUL\xba\xbe'
    if (packet[:6]!=magic or struct.unpack_from('>H',packet,6)[0]!=2
            or struct.unpack_from('>Q',packet,8)[0]!=len(packet)
            or struct.unpack_from('>Q',packet,256)[0]!=offset
            or any(packet[264:448]) or any(packet[512:4096])):
        raise ValueError('LUKS2 metadata copy has invalid binary fields')
    def text(start,end):
        value=packet[start:end];head,separator,tail=value.partition(b'\0')
        if not separator or any(tail):raise ValueError('LUKS2 metadata string is not canonically terminated')
        try:return head.decode('ascii','strict')
        except UnicodeError:raise ValueError('LUKS2 metadata string is not ASCII') from None
    algorithm=text(72,104)
    if algorithm not in {'sha256','sha512'}:raise ValueError('LUKS2 metadata checksum algorithm is not admitted')
    identifier=text(168,208)
    try:valid_uuid=str(uuid.UUID(identifier))==identifier and uuid.UUID(identifier).int>0
    except ValueError:valid_uuid=False
    if not valid_uuid or text(24,72) or text(208,256) or not any(packet[104:168]):
        raise ValueError('fresh LUKS2 metadata UUID, labels or header salt differ from policy')
    unsigned=bytearray(packet);unsigned[448:512]=b'\0'*64
    checksum=hashlib.new(algorithm,unsigned).digest()
    if not hmac.compare_digest(packet[448:512],checksum+b'\0'*(64-len(checksum))):
        raise ValueError('LUKS2 metadata checksum does not match')
    raw,separator,tail=packet[4096:].partition(b'\0')
    if not separator or any(tail):raise ValueError('LUKS2 JSON padding is not terminated and zero filled')
    try:metadata=load_json(raw)
    except (ValueError,UnicodeError,RecursionError):raise ValueError('LUKS2 JSON metadata is invalid') from None
    if not isinstance(metadata,dict):raise ValueError('LUKS2 JSON metadata is not an object')
    # The unprojected object stays inside the observer. Do not save it or its hash.
    return {'uuid':identifier,'sequence':struct.unpack_from('>Q',packet,16)[0],
            'checksum':algorithm,'metadata':metadata}


def project_luks2_profile(metadata, header_bytes, source_bytes, *, cipher='aes'):
    import base64
    import binascii
    if (cipher not in ('aes', 'serpent', 'twofish')
            or not isinstance(metadata,dict) or set(metadata)!={'keyslots','tokens','segments','digests','config'}
            or type(header_bytes) is not int or not 16384<=header_bytes<=4194304 or header_bytes&(header_bytes-1)
            or type(source_bytes) is not int or source_bytes!=536870912):
        raise ValueError('fresh LUKS2 metadata does not have the fixed smoke structure')
    def object_(value,required,optional=()):
        if not isinstance(value,dict) or not set(required)<=set(value)<=set(required)|set(optional):
            raise ValueError('fresh LUKS2 metadata object fields differ from policy')
        return value
    def integer(value,low,high):
        if type(value) is not int or not low<=value<=high:raise ValueError('LUKS2 numeric cost or geometry is outside policy')
        return value
    def decimal(value):
        if (not isinstance(value,str) or not value or len(value)>20 or not value.isascii() or not value.isdecimal()
                or str(int(value))!=value or int(value)>18446744073709551615):
            raise ValueError('LUKS2 extent is not a canonical unsigned decimal')
        return int(value)
    def encoded(value,length):
        if not isinstance(value,str) or len(value)>128:raise ValueError('LUKS2 private metadata encoding is invalid')
        try:raw=base64.b64decode(value,validate=True)
        except (ValueError,binascii.Error):raise ValueError('LUKS2 private metadata encoding is invalid') from None
        if len(raw)!=length or not any(raw) or base64.b64encode(raw).decode('ascii')!=value:
            raise ValueError('LUKS2 private metadata length or encoding is invalid')
    if metadata['tokens']!={} or any(not isinstance(metadata[k],dict) or set(metadata[k])!={'0'}
                                    for k in ('keyslots','segments','digests')):
        raise ValueError('fresh LUKS2 metadata must have one bound keyslot and segment without tokens')
    config=object_(metadata['config'],('json_size','keyslots_size'),('flags','requirements'))
    if config.get('flags',[])!=[] or config.get('requirements',{})!={}:
        raise ValueError('fresh LUKS2 metadata has unexpected persistent flags or requirements')
    keyslots_bytes=decimal(config['keyslots_size'])
    if decimal(config['json_size'])!=header_bytes-4096 or keyslots_bytes<=0 or keyslots_bytes%4096:
        raise ValueError('LUKS2 declared metadata and keyslot extent are inconsistent')
    expected_encryption = cipher + '-xts-plain64'
    sectors = (4096,) if cipher == 'twofish' else (512, 4096)
    memory_limit = 2097152 if cipher == 'serpent' else 1048576
    segment=object_(metadata['segments']['0'],('type','offset','iv_tweak','size','encryption','sector_size'))
    sector=integer(segment['sector_size'],512,4096);payload_offset=decimal(segment['offset'])
    if (segment['type']!='crypt' or segment['encryption']!=expected_encryption or segment['iv_tweak']!='0'
            or segment['size']!='dynamic' or sector not in sectors or payload_offset%4096
            or payload_offset<2*header_bytes+keyslots_bytes or payload_offset>=source_bytes
            or (source_bytes-payload_offset)%sector):
        raise ValueError('LUKS2 payload cipher or complete dynamic geometry differs from policy')
    slot=object_(metadata['keyslots']['0'],('type','key_size','area','kdf','af'),('priority',))
    if slot['type']!='luks2' or integer(slot['key_size'],64,64)!=64 or integer(slot.get('priority',1),1,2) not in {1,2}:
        raise ValueError('fresh LUKS2 keyslot type or key size differs from policy')
    area=object_(slot['area'],('type','offset','size','encryption','key_size'))
    start,size=decimal(area['offset']),decimal(area['size'])
    if (area['type']!='raw' or area['encryption']!=expected_encryption or integer(area['key_size'],64,64)!=64
            or start<2*header_bytes or start%4096 or size%4096 or size<64*4000
            or start+size>2*header_bytes+keyslots_bytes):
        raise ValueError('LUKS2 keyslot area is outside its declared reserved extent')
    af=object_(slot['af'],('type','stripes','hash'))
    if af['type']!='luks1' or integer(af['stripes'],4000,4000)!=4000 or af['hash'] not in {'sha256','sha512'}:
        raise ValueError('LUKS2 anti-forensic metadata differs from policy')
    kdf=object_(slot['kdf'],('type','time','memory','cpus','salt'))
    if kdf['type']!='argon2id':raise ValueError('LUKS2 password KDF differs from policy')
    iterations=integer(kdf['time'],4,4294967295);cpus=integer(kdf['cpus'],1,4)
    memory=integer(kdf['memory'],32,memory_limit)
    if memory<8*cpus:raise ValueError('LUKS2 Argon2 memory is insufficient for its lanes')
    encoded(kdf['salt'],32)
    digest=object_(metadata['digests']['0'],('type','keyslots','segments','hash','iterations','salt','digest'))
    if (digest['type']!='pbkdf2' or digest['keyslots']!=['0'] or digest['segments']!=['0']
            or digest['hash'] not in {'sha256','sha512'}):
        raise ValueError('LUKS2 volume-key digest does not bind the sole slot and segment')
    integer(digest['iterations'],1000,4294967295);encoded(digest['salt'],32)
    encoded(digest['digest'],32 if digest['hash']=='sha256' else 64)
    # --pbkdf-memory is a maximum. --iter-time is a calibration target, not a
    # stored millisecond value. The header cannot establish invocation policy.
    return {'format':'luks2','cipher':expected_encryption,'key_bits':512,'sector_bytes':sector,
            'payload_offset':payload_offset,'payload_bytes':source_bytes-payload_offset,
            'keyslots':1,'bound_segments':1,'tokens':0,'kdf':'argon2id',
            'argon2_iterations':iterations,'argon2_memory_kib':memory,'argon2_cpus':cpus,
            'invocation_policy_proven':False}


def read_luks2_profile(descriptor, *, cipher='aes'):
    import os
    import stat
    import struct
    before=os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode) or before.st_size!=536870912:
        raise ValueError('LUKS2 profile requires the held fixed-size regular smoke image')
    prefix=os.pread(descriptor,4096,0)
    if len(prefix)!=4096:raise ValueError('LUKS2 profile binary header is truncated')
    size=struct.unpack_from('>Q',prefix,8)[0]
    if not 16384<=size<=4194304 or size&(size-1):raise ValueError('LUKS2 profile metadata size exceeds policy')
    primary=os.pread(descriptor,size,0);secondary=os.pread(descriptor,size,size)
    first=decode_luks2_copy(primary,0);second=decode_luks2_copy(secondary,size)
    if (first!=second or primary[104:168]==secondary[104:168]):
        raise ValueError('fresh LUKS2 redundant metadata copies differ or reuse their header salt')
    profile=project_luks2_profile(first['metadata'],size,before.st_size,cipher=cipher)
    if os.pread(descriptor,size,0)!=primary or os.pread(descriptor,size,size)!=secondary:
        raise ValueError('LUKS2 metadata changed during read-only profile observation')
    after=os.fstat(descriptor)
    fields=lambda value:(value.st_dev,value.st_ino,value.st_mode,value.st_uid,value.st_gid,value.st_nlink,value.st_size)
    if fields(before)!=fields(after):raise ValueError('LUKS2 source identity changed during profile observation')
    return profile|{'uuid':first['uuid'],'header_bytes':size,'metadata_sequence':first['sequence'],
                    'metadata_copies':2,'metadata_checksums_valid':True,'checksum_algorithm':first['checksum']}
