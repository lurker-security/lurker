import struct
import unittest
from unittest.mock import MagicMock,patch

from lurker_lab.suites.linux.linux_unix_peer import decode_unix_peer,linux_unix_peer


def response(inode=73,peer=74,sequence=1,port=1001,cookie=(17,0)):
    data=struct.pack('=BBBBIII',1,1,1,0,inode,*cookie)
    data+=struct.pack('=HHI',8,2,peer)+struct.pack('=HHBxxx',5,6,0)+struct.pack('=HHI',8,7,1000)
    return struct.pack('=IHHII',16+len(data),20,0,sequence,port)+data


class UnixPeerControls(unittest.TestCase):
    def test_exact_connected_peer_projects_only_kernel_identity_and_original_cookie(self):
        self.assertEqual(decode_unix_peer(response(),73,1,1001),
             {'schema':1,'socket_inode':73,'peer_inode':74,'cookie':[17,0],'uid':1000,'type':'stream','state':'established','shutdown':0})
        self.assertEqual(decode_unix_peer(response(),73,1,1001,[17,0])['peer_inode'],74)

    def test_foreign_inode_sequence_port_or_cookie_cannot_reuse_an_observation(self):
        for packet,cookie in ((response(inode=75),None),(response(sequence=2),None),(response(port=1002),None),
                               (response(peer=0),None),(response(peer=73),None),(response(),[18,0])):
            with self.assertRaises(ValueError):decode_unix_peer(packet,73,1,1001,cookie)

    def test_nonstream_shutdown_error_truncated_or_extra_attribute_refuses(self):
        for offset,value in ((4,2),(6,2),(16,2),(17,2),(18,10),(19,1),(40,1),(44,1)):
            packet=bytearray(response());packet[offset]=value
            with self.assertRaises(ValueError):decode_unix_peer(bytes(packet),73,1,1001)
        for packet in (response()[:-1],response()+b'private-application-bytes'):
            with self.assertRaises(ValueError) as failure:decode_unix_peer(packet,73,1,1001)
            self.assertNotIn('private-application-bytes',str(failure.exception))

    def test_single_read_only_exact_query_requests_only_peer_and_uid_without_dumping_or_stream_io(self):
        channel=MagicMock();channel.__enter__.return_value=channel;channel.getsockname.return_value=(1001,0)
        channel.sendto.return_value=40;channel.recvmsg.return_value=(response(),[],0,(0,0))
        with patch('platform.system',return_value='Linux'),patch('socket.AF_NETLINK',16,create=True),patch('socket.socket',return_value=channel):
            self.assertEqual(linux_unix_peer(73)['peer_inode'],74)
        request=channel.sendto.call_args.args[0]
        self.assertEqual(struct.unpack('=IHHIIBBHIIIII',request),(40,20,1,1,1001,1,0,0,4294967295,73,0x44,4294967295,4294967295))
        channel.sendto.assert_called_once_with(request,(0,0));channel.recvmsg.assert_called_once_with(4096,0)

    def test_invalid_inode_and_foreign_runtime_refuse_before_opening_a_kernel_socket(self):
        with patch('platform.system',return_value='Linux'),patch('socket.socket') as opening:
            for inode,cookie in ((True,None),(0,None),(4294967296,None),(73,[True,0]),(73,[0,0])):
                with self.assertRaises(ValueError):linux_unix_peer(inode,cookie)
            opening.assert_not_called()
