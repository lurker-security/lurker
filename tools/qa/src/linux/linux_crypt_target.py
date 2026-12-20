"""Read only active dm-crypt INFO status; never request key-bearing table data."""

from .linux_guard import root_path


def decode_crypt_status(packet, mapper):
    import os
    import struct
    if type(packet) not in {bytes,bytearray} or len(packet)!=4096:
        raise ValueError('native crypt status has an unknown bounded ABI')
    version=struct.unpack_from('=III',packet,0)
    size,start,count,opens,flags,event,padding=struct.unpack_from('=IIIiIII',packet,12)
    device=struct.unpack_from('=Q',packet,40)[0]
    major,minor=os.major(mapper['block_device']),os.minor(mapper['block_device'])
    expected_device=(minor&255)|(major<<8)|((minor&~255)<<12)
    if (version[0]!=4 or size!=353 or start!=312 or count!=1 or opens<0 or flags!=32 or padding
            or device!=expected_device):
        raise ValueError('native crypt status is not one complete active writable target')
    def native_text(begin,end):
        raw=bytes(packet[begin:end]);head,separator,tail=raw.partition(b'\0')
        if not separator or any(tail):raise ValueError('native crypt status identity is not canonically terminated')
        try:return head.decode('ascii','strict')
        except UnicodeError:raise ValueError('native crypt status identity is not ASCII') from None
    if native_text(48,176)!=mapper['name'] or native_text(176,305)!=mapper['uuid']:
        raise ValueError('native crypt status differs from the original mapper identity')
    sector,length,status,next_=struct.unpack_from('=QQiI',packet,312)
    if (sector!=0 or length*512!=mapper['bytes'] or status!=0 or next_!=48
            or native_text(336,352)!='crypt' or packet[352]!=0):
        raise ValueError('native mapper is not the complete crypt target with empty INFO status')
    # Open count is transient, and the status string is deliberately not returned.
    return {'target':'crypt','target_count':1,'start_sector':0,'length_sectors':length,
            'active':True,'readonly':False,'suspended':False,'event':event,'status_payload_empty':True}


def linux_crypt_target(mapper):
    import fcntl
    import os
    import platform
    import re
    import stat
    import struct
    if (os.geteuid()!=0 or platform.system()!='Linux' or struct.calcsize('P')!=8
            or not isinstance(mapper,dict) or type(mapper.get('block_device')) is not int or mapper['block_device']<=0
            or type(mapper.get('bytes')) is not int or mapper['bytes']<=0 or mapper['bytes']%512
            or not isinstance(mapper.get('name'),str) or re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.+-]{0,126}',mapper['name']) is None
            or not isinstance(mapper.get('uuid'),str)
            or re.fullmatch(r'CRYPT-(?:LUKS[12]-[a-f0-9]{32}|TCRYPT)-'+re.escape(mapper['name']),mapper['uuid']) is None):
        raise ValueError('native crypt target inspection requires its administrator mapper identity')
    root_path('/dev/mapper',True)
    descriptor=os.open('/dev/mapper/control',os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        before=os.fstat(descriptor)
        if (not stat.S_ISCHR(before.st_mode) or before.st_uid!=0 or before.st_mode&0o002
                or before.st_rdev!=os.makedev(10,236)):
            raise ValueError('native mapper control node has an unsafe identity')
        packet=bytearray(4096)
        struct.pack_into('=IIIII',packet,0,4,0,0,len(packet),312)
        name=mapper['name'].encode('ascii');packet[48:48+len(name)]=name
        # DM_TABLE_STATUS, flags=0 selects STATUSTYPE_INFO. In particular, do
        # not set DM_STATUS_TABLE_FLAG or DM_IMA_MEASUREMENT_FLAG.
        fcntl.ioctl(descriptor,0xc138fd0c,packet,True)
        result=decode_crypt_status(packet,mapper)
        after=os.lstat('/dev/mapper/control')
        fields=lambda info:(info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_gid,info.st_rdev)
        if fields(before)!=fields(after):raise ValueError('native mapper control node changed during observation')
        return result
    finally:os.close(descriptor)
