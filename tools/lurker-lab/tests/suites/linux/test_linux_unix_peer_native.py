"""Real owned socket pairs on an assigned Linux VM; no application or storage mutation."""

import json
import os
from pathlib import Path
import platform
import socket
import unittest

from lurker_lab.common.transport.ssh import Identity
from lurker_lab.suites.linux.linux_unix_peer import linux_unix_peer


@unittest.skipUnless(platform.system()=='Linux' and os.environ.get('LURKER_LAB_ISOLATION_HOST'),
                     'an assigned Linux VM is required')
class NativeUnixPeerControls(unittest.TestCase):
    def test_original_bidirectional_peer_cookie_uid_and_natural_close(self):
        identity=Identity(**json.loads(Path(os.environ['LURKER_LAB_ISOLATION_HOST']).read_bytes()))
        self.assertEqual((identity.uid,identity.system),(os.getuid(),'Linux'))
        first,second=socket.socketpair(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            left,right=os.fstat(first.fileno()).st_ino,os.fstat(second.fileno()).st_ino
            a=linux_unix_peer(left);b=linux_unix_peer(right)
            self.assertEqual((a['peer_inode'],b['peer_inode']),(right,left))
            self.assertEqual((a['uid'],b['uid']),(os.getuid(),os.getuid()))
            self.assertEqual(linux_unix_peer(left,a['cookie']),a)
            with self.assertRaises(ValueError):linux_unix_peer(left,[(a['cookie'][0]+1)&4294967295,a['cookie'][1]])
            first.sendall(b'owned-control-bytes')
            linux_unix_peer(left,a['cookie'])
            self.assertEqual(second.recv(19),b'owned-control-bytes')  # The observer did not consume stream bytes.
        finally:first.close();second.close()
        with self.assertRaises(ValueError):linux_unix_peer(left,a['cookie'])
