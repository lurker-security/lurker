import copy
import os
import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_lease_identity import lease_primitives_source,linux_lease_source_peer


class NativeLeaseJoinControls(unittest.TestCase):
    def setUp(self):
        self.source={'device':2049,'inode':73,'uid':1000,'gid':1000,'mode':0o100600,'links':1,'bytes':536870912}
        self.loop={'source':self.source,'boot':'original','autoclear':True,'readonly':False,'offset':0,'size_limit':0,
                   'bytes':536870912,'block_device':os.makedev(7,7),'loop':'/dev/loop7'}
        def identity(pid,uid):return {'pid':pid,'uids':[uid]*4,'boot':'original','start_ticks':pid,'state':'S',
                                      'namespaces':{'mnt':'same','pid':'same','net':'same','user':'same'}}
        self.client=identity(100001,1000);self.helper=identity(100002,0);self.observer=identity(os.getpid(),0)
        self.client_fds=[{'fd':9,'kind':'socket','inode':91}]
        self.helper_fds=[{'fd':4,'kind':'regular','flags':os.O_RDONLY,**self.source},
                         {'fd':5,'kind':'block','flags':os.O_RDWR,'rdevice':os.makedev(7,7)},
                         {'fd':6,'kind':'socket','inode':92}]
        self.peers={91:{'socket_inode':91,'peer_inode':92,'uid':1000,'cookie':[11,0]},
                    92:{'socket_inode':92,'peer_inode':91,'uid':0,'cookie':[12,0]}}
        module='lurker_lab.suites.linux.linux_lease_identity.'
        self.enterContext(patch('os.geteuid',return_value=0));self.enterContext(patch('platform.system',return_value='Linux'))
        self.identities=self.enterContext(patch(module+'linux_process_identity',side_effect=self.identity))
        self.descriptors=self.enterContext(patch(module+'linux_process_descriptors',side_effect=self.fds))
        self.peer=self.enterContext(patch(module+'linux_unix_peer',side_effect=lambda inode,cookie=None:self.peers[inode]))

    def identity(self,pid):return self.client if pid==self.client['pid'] else self.helper if pid==self.helper['pid'] else self.observer
    def fds(self,pid):return self.client_fds if pid==self.client['pid'] else self.helper_fds

    def test_live_original_source_loop_processes_and_bidirectional_peer_are_joined_without_other_fd_data(self):
        result=linux_lease_source_peer(self.client,self.helper,self.source,self.loop)
        self.assertEqual((result['source_fds'],result['loop_fds'],result['control']['client_fd']),([4],[5],9))
        self.assertEqual(self.peer.call_args_list[-1].args,(91,[11,0]))

    def test_wrong_source_access_inode_loop_device_and_non_autoclear_backing_refuse(self):
        original=copy.deepcopy(self.helper_fds)
        for index,change in ((0,{'flags':os.O_WRONLY}),(0,{'flags':0x200000}),(0,{'inode':74}),
                              (1,{'flags':os.O_RDONLY}),(1,{'rdevice':os.makedev(7,8)})):
            self.helper_fds=copy.deepcopy(original);self.helper_fds[index].update(change)
            with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper,self.source,self.loop)
        self.helper_fds=original
        with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper,self.source,self.loop|{'autoclear':False})

    def test_foreign_uid_namespace_boot_or_socket_peer_cannot_supply_positive_ownership(self):
        for change in ({'uids':[1000]*4},{'namespaces':{'mnt':'foreign'}},{'boot':'foreign'},{'state':'Z'}):
            with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper|change,self.source,self.loop)
        self.peers[91]['peer_inode']=93
        with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper,self.source,self.loop)

    def test_a_reused_original_process_birth_or_replaced_descriptor_refuses(self):
        original=self.identity
        self.identities.side_effect=lambda pid:original(pid)|({'start_ticks':999} if pid==self.helper['pid'] else {})
        with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper,self.source,self.loop)
        self.identities.side_effect=original
        self.descriptors.side_effect=[self.client_fds,self.helper_fds,[]]
        with self.assertRaises(ValueError):linux_lease_source_peer(self.client,self.helper,self.source,self.loop)

class FrozenLeasePrimitiveControls(unittest.TestCase):
    def test_frozen_primitive_library_compiles_without_sdk_import_or_mutating_device_commands(self):
        source=lease_primitives_source();compile(source,'<native-lease-primitives>','exec')
        for forbidden in ('import lurker_lab','from lurker_lab','subprocess','LOOP_CONFIGURE','os.kill','O_RDWR|'):
            self.assertNotIn(forbidden,source)
        self.assertLess(len(source.encode()),128*1024)
