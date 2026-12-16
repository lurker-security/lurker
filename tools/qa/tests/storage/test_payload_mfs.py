"""Memory FFS lease controls with declared inert native observations."""

import unittest
from unittest.mock import Mock,patch

from lurker_lab.suites.storage.payload_mfs import control_mfs_provider, control_mfs_terminal


class PayloadMfsControls(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch('platform.system',return_value='OpenBSD'))
        self.claim={'fixture':'mfs','mountpoint':'/protected/owned/mount','lock':{'token':'original'}}
        self.native={'filesystem':'mfs','readonly':False,'source':'mfs:1234','fsid':'1234000000000001'}
        self.observe=self.enterContext(patch('lurker_lab.suites.storage.payload_mfs.observe_openbsd_mount',return_value=self.native))
        self.process={'pid':1234,'signature':'original birth','signature_tz':'UTC'}
        self.birth=self.enterContext(patch('lurker_lab.suites.storage.payload_mfs.startup_process',return_value=self.process))

    def test_provider_lease_binds_native_fsid_source_and_root_process_birth(self):
        query=Mock(return_value={'exit':0,'stdout':'0 mount_mfs\n','stderr':''})
        self.assertEqual(control_mfs_provider(self.claim,query),{'schema':1,'native':self.native,'process':self.process})
        self.observe.assert_called_once_with({'schema':1,'lock':self.claim['lock'],'path':self.claim['mountpoint']})
        self.birth.assert_called_once_with(query,1234)

    def test_other_source_readonly_and_foreign_provider_refuse(self):
        query=Mock(return_value={'exit':0,'stdout':'0 mount_mfs\n','stderr':''})
        for fields in ({'source':'mfs:0'},{'source':'foreign:1234'},{'readonly':True},{'filesystem':'ffs'}):
            self.observe.return_value=self.native|fields
            with self.assertRaises(ValueError):control_mfs_provider(self.claim,query)
        self.observe.return_value=self.native
        for value in ({'exit':0,'stdout':'1234 mount_mfs\n','stderr':''}, {'exit':0,'stdout':'0 unrelated\n','stderr':''},
                      {'exit':1,'stdout':'','stderr':'ps failed'}):
            query.return_value=value
            with self.assertRaises(ValueError):control_mfs_provider(self.claim,query)

    def test_terminal_requires_original_absence_and_does_not_signal(self):
        query=Mock();absent=Mock(side_effect=[False,True]);provider={'process':self.process}
        with patch('time.sleep'):
            result=control_mfs_terminal(provider,query,absent)
        self.assertTrue(result['original_absent'])
        query.assert_not_called()
        self.assertEqual(absent.call_count,2)
        with patch('time.sleep'),self.assertRaisesRegex(ValueError,'still live'):
            control_mfs_terminal(provider,query,Mock(return_value=False))
