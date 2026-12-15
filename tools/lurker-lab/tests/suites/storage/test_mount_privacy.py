"""Privacy protocol refusal controls; actual foreign UID probes run on assigned VMs."""

import errno
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.suites.storage.mount_privacy import (privacy_packet, privacy_target_snapshot, run_privacy_probe,
                                            validate_privacy_denials, validate_privacy_identity)
from lurker_lab.suites.storage.mount_privacy_program import administrator_mount_privacy_source


class MountPrivacyControls(unittest.TestCase):
    def test_all_frozen_os_programs_compile_and_refuse_invalid_requests_before_any_activity(self):
        for system in ('Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'):
            source=administrator_mount_privacy_source(system)
            self.assertLess(len(source.encode()),64*1024)
            self.assertNotIn('from lurker_lab',source)
            compile(source,'fixed-privacy-program','exec')
            result=subprocess.run([sys.executable,'-I','-S','-B','-c',source],input=b'{}',capture_output=True,check=False)
            self.assertEqual((result.returncode,result.stderr),(1,b''))
            self.assertEqual(json.loads(result.stdout)['state'],'refused')
        with self.assertRaises(ValueError):administrator_mount_privacy_source('Darwin')

    def test_identity_requires_actual_distinct_ids_removed_root_and_no_extra_groups(self):
        user=SimpleNamespace(pw_uid=2001,pw_gid=2002)
        value={'schema':1,'pid':333,'uid':2001,'euid':2001,'gid':2002,'egid':2002,
               'groups':[],'administrator_removed':True,'stage':'ready'}
        validate_privacy_identity(value,user,333,'ready')
        validate_privacy_identity(value|{'groups':[2002]},user,333,'ready')
        for fields in ({'schema':True},{'uid':0},{'egid':0},{'groups':[2002,3000]},
                       {'administrator_removed':1},{'stage':'observed'},{'unexpected':'field'}):
            with self.assertRaises(ValueError):validate_privacy_identity(value|fields,user,333,'ready')

    def observation(self):
        return {'parent_traversed':True,'cwd':'/protected/transaction',
                'observations':[{'target':name,'opened':False,'errno':errno.EACCES}
                                for name in ('mount-root','payload-directory','bitcoin-file')]}

    def test_three_actual_denials_require_traversal_and_exact_target_order(self):
        value=self.observation();validate_privacy_denials(value,'/protected/transaction/mount')
        for fields in ({'parent_traversed':False},{'parent_traversed':1},{'cwd':'/unrelated'},
                       {'observations':list(reversed(value['observations']))}):
            with self.assertRaises(ValueError):validate_privacy_denials(value|fields,'/protected/transaction/mount')

    def test_allowed_access_and_wrong_error_never_count_as_privacy_success(self):
        for row in ({'target':'bitcoin-file','opened':True,'bytes_read':1},
                    {'target':'bitcoin-file','opened':False,'errno':errno.ENOENT},
                    {'target':'bitcoin-file','opened':False,'errno':True}):
            value=self.observation();value['observations'][-1]=row
            with self.assertRaises(ValueError):validate_privacy_denials(value,'/protected/transaction/mount')

    def test_proof_packet_is_bounded_and_rejects_duplicate_fields_or_incomplete_output(self):
        with tempfile.TemporaryFile() as stream:
            for packet in (b'{"schema":1}\n',b'{"schema":1,"schema":2}\n',b'{}',b'x'*4096+b'\n'):
                stream.seek(0);stream.truncate();stream.write(packet);stream.seek(0)
                if packet==b'{"schema":1}\n':self.assertEqual(privacy_packet(stream.fileno()),{'schema':1})
                else:
                    with self.assertRaises(ValueError):privacy_packet(stream.fileno())

    def test_nontraversable_parent_refuses_before_opening_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            parent=Path(directory).resolve();parent.chmod(0o700)
            with patch('lurker_lab.suites.storage.mount_privacy.root_path',side_effect=lambda path,*args:path):
                with self.assertRaisesRegex(ValueError,'not traversable'):privacy_target_snapshot(parent/'mount')

    def test_missing_distinct_unprivileged_account_refuses_before_fixture_io(self):
        claim={'lock':{'uid':1234}};query=Mock()
        for user in (SimpleNamespace(pw_uid=0,pw_gid=1000),SimpleNamespace(pw_uid=1000,pw_gid=0),
                     SimpleNamespace(pw_uid=1234,pw_gid=1234)):
            with patch('pwd.getpwnam',return_value=user),self.assertRaisesRegex(ValueError,'distinct unprivileged'):
                run_privacy_probe(Path('/not-accessed'),claim,query)
        query.assert_not_called()
