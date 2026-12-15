"""Read one connected UNIX stream's peer through the native SOCK_DIAG interface."""


def decode_unix_peer(packet,inode,sequence,port,cookie=None):
    import struct
    if type(packet) is not bytes or not 32<=len(packet)<=4096:
        raise ValueError('native UNIX peer response has invalid bounded geometry')
    length,kind,flags,observed_sequence,observed_port=struct.unpack_from('=IHHII',packet)
    if (length!=len(packet) or kind!=20 or flags!=0 or observed_sequence!=sequence or observed_port!=port):
        raise ValueError('native UNIX peer response does not match the original exact query')
    family,socket_type,state,padding,observed_inode,first,second=struct.unpack_from('=BBBBIII',packet,16)
    observed_cookie=[first,second]
    if (family!=1 or socket_type!=1 or state!=1 or padding or observed_inode!=inode
            or observed_cookie in ([0,0],[4294967295,4294967295])
            or (cookie is not None and observed_cookie!=cookie)):
        raise ValueError('native UNIX peer is not the original established stream socket')
    attributes={};offset=32
    while offset<len(packet):
        if len(packet)-offset<4:raise ValueError('native UNIX peer attribute header is truncated')
        size,identifier=struct.unpack_from('=HH',packet,offset)
        if size<4 or size>len(packet)-offset or identifier not in {2,6,7} or identifier in attributes:
            raise ValueError('native UNIX peer attributes are malformed or unexpected')
        attributes[identifier]=packet[offset+4:offset+size];offset+=(size+3)&~3
    if (offset!=len(packet) or set(attributes)!={2,6,7} or len(attributes[2])!=4
            or attributes[6]!=b'\0' or len(attributes[7])!=4):
        raise ValueError('native UNIX peer lacks complete connected identity attributes')
    peer=struct.unpack('=I',attributes[2])[0];uid=struct.unpack('=I',attributes[7])[0]
    if peer==0 or peer==inode:raise ValueError('native UNIX peer has no distinct positive peer inode')
    return {'schema':1,'socket_inode':inode,'peer_inode':peer,'cookie':observed_cookie,'uid':uid,
            'type':'stream','state':'established','shutdown':0}


def linux_unix_peer(inode,cookie=None):
    import platform
    import socket
    import struct
    if (platform.system()!='Linux' or type(inode) is not int or not 1<=inode<=4294967295
            or (cookie is not None and (not isinstance(cookie,list) or len(cookie)!=2
                 or any(type(value) is not int or not 0<=value<=4294967295 for value in cookie)
                 or cookie in ([0,0],[4294967295,4294967295])))):
        raise ValueError('native UNIX peer query requires one exact socket inode and optional original cookie')
    with socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,4) as channel:  # NETLINK_SOCK_DIAG.
        channel.settimeout(5);channel.bind((0,0));port=channel.getsockname()[0];sequence=1
        original_cookie=cookie if cookie is not None else [4294967295,4294967295]
        # SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST only: exact query, never a dump.
        # Request only peer and UID metadata. Do not read application bytes.
        request=struct.pack('=IHHIIBBHIIIII',40,20,1,sequence,port,1,0,0,4294967295,inode,0x44,*original_cookie)
        if channel.sendto(request,(0,0))!=len(request):raise ValueError('native UNIX peer query was incomplete')
        packet,ancillary,flags,sender=channel.recvmsg(4096,0)
        if sender!=(0,0) or ancillary or flags:
            raise ValueError('native UNIX peer response is not one complete kernel datagram')
        return decode_unix_peer(packet,inode,sequence,port,cookie)
