"""Inert supervisor protocol controls; these do not create native mounts."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from lurker_lab.suites.storage.payload_fixture import (control_commands, control_process_absent, control_user_file, drop_control_user,
                                               control_worker_inputs, payload_control_operation, retire_payload_control)
from lurker_lab.suites.storage.payload_fixture_program import administrator_payload_control_source


class PayloadFixtureControls(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory();self.addCleanup(directory.cleanup)
        self.root=Path(directory.name).resolve()

    def test_frozen_program_compiles_for_each_vm_without_loading_sdk_as_root(self):
        for system in ('Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'):
            source=administrator_payload_control_source(system)
            self.assertLess(len(source.encode()),128*1024)
            compile(source,'protected-payload-supervisor','exec')
            self.assertNotIn('from lurker_lab',source.split("code='",1)[0])
            self.assertIn('drop_control_user(user)',source)
            self.assertIn('os.setuid(user.pw_uid)',source)
            self.assertNotIn('SIGKILL',source)
            self.assertNotIn('shutil.rmtree',source)
        with self.assertRaises(ValueError):administrator_payload_control_source('Darwin')

    def test_user_input_requires_original_regular_single_link_file(self):
        path=self.root/'public';path.write_bytes(b'fixed public control\n');path.chmod(0o600)
        record=control_user_file(str(path),os.getuid())
        self.assertEqual(record['sha256'],hashlib.sha256(path.read_bytes()).hexdigest())
        link=self.root/'link';link.symlink_to(path)
        with self.assertRaises(ValueError):control_user_file(str(link),os.getuid())
        link.unlink();os.link(path,link)
        with self.assertRaises(ValueError):control_user_file(str(path),os.getuid())
        link.unlink();path.chmod(0o622)
        with self.assertRaises(ValueError):control_user_file(str(path),os.getuid())

    def test_frozen_journal_reader_has_its_complete_standard_library_dependencies(self):
        path=self.root/'public.json';path.write_text('{"schema":1}');path.chmod(0o600)
        for system in ('Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'):
            source=administrator_payload_control_source(system)
            namespace={}
            exec(compile(source[:source.rfind('\ntry:\n')],'frozen-supervisor-definitions','exec'),namespace)
            namespace['root_path']=lambda path:path  # Inert user-owned journal boundary only.
            self.assertEqual(namespace['root_record'](path),{'schema':1})

    def test_worker_inputs_refuse_changed_pins_and_unknown_fields(self):
        selected={}
        for name in ('python','tools','manifest'):
            path=self.root/name;path.write_bytes(('public '+name).encode());path.chmod(0o700 if name=='python' else 0o600)
            selected[name]=str(path)
            if name!='python':selected[name+'_sha256']=hashlib.sha256(path.read_bytes()).hexdigest()
        self.assertEqual(set(control_worker_inputs(selected,os.getuid())),{'python','tools','manifest'})
        with self.assertRaises(ValueError):control_worker_inputs(selected|{'manifest_sha256':'0'*64},os.getuid())
        with self.assertRaises(ValueError):control_worker_inputs(selected|{'argv':['arbitrary']},os.getuid())

    def test_group_writable_login_sdk_is_allowed_only_after_drop_and_never_as_payload_input(self):
        path=self.root/'sdk-python';path.write_bytes(b'public executable protocol fixture');path.chmod(0o775)
        self.assertEqual(control_user_file(str(path),os.getuid(),True)['bytes'],path.stat().st_size)
        with self.assertRaises(ValueError):control_user_file(str(path),os.getuid())
        path.chmod(0o777)
        with self.assertRaises(ValueError):control_user_file(str(path),os.getuid(),True)

    def test_fixed_native_mount_commands_are_bounded_and_never_force_unmount(self):
        with patch('lurker_lab.suites.storage.payload_fixture.root_path',side_effect=lambda path,*args:path),patch.object(Path,'resolve',lambda path,**kwargs:path),patch.object(Path,'stat',return_value=Mock(st_mode=0o100755)):
            for system in ('Linux','FreeBSD','NetBSD','OpenBSD','DragonFly'):
                mount,unmount=control_commands(system,self.root/'mount',1234,1235)
                self.assertIn('65536' if system=='OpenBSD' else '33554432',' '.join(mount))
                self.assertIn('262144' if system=='OpenBSD' else '128',' '.join(mount))
                self.assertEqual(unmount[-1],str(self.root/'mount'))
                self.assertEqual(len(unmount),2)
                self.assertNotIn('-f',unmount)
        with self.assertRaises(ValueError):control_commands('Darwin',self.root/'mount',1234,1235)

    def test_process_absence_requires_a_complete_native_observation(self):
        process={'pid':12345,'signature':'original birth'}
        self.assertTrue(control_process_absent(lambda argv:{'exit':1,'stdout':'','stderr':''},process))
        self.assertFalse(control_process_absent(lambda argv:{'exit':0,'stdout':'original birth\n','stderr':''},process))
        self.assertTrue(control_process_absent(lambda argv:{'exit':0,'stdout':'another birth\n','stderr':''},process))
        for value in ({'exit':1,'stdout':'','stderr':'ps failed'}, {'exit':0,'stdout':'','stderr':''}):
            with self.assertRaises(ValueError):control_process_absent(lambda argv:value,process)

    def test_absent_transaction_inspection_is_read_only_and_keeps_original_owner(self):
        base=self.root/'protected-controls';base.mkdir()
        request={'schema':1,'action':'inspect','transaction':'a'*32,'lock':{'token':'original'}}
        with patch('lurker_lab.suites.storage.payload_fixture.PAYLOAD_CONTROL_BASE',str(base)),patch('lurker_lab.suites.storage.payload_fixture.guard_owner',side_effect=lambda owner:owner),patch('lurker_lab.suites.storage.payload_fixture.root_path',side_effect=lambda path,*args:path) as checked:
            result=payload_control_operation(request)
        self.assertEqual((result['state'],result['lock'],result['root_absent']),('absent',request['lock'],True))
        checked.assert_called_once_with(base,True)
        self.assertEqual(list(base.iterdir()),[])

    def retirement_fixture(self):
        journal=self.root/'journal';journal.mkdir()
        mount=self.root/'mount';mount.mkdir()
        process={'pid':12345,'signature':'original birth','signature_tz':'UTC'}
        lease={'device':123,'inode':456}
        claim={'schema':1,'lock':{'token':'original'},'controller':{'pid':999,'signature':'parent birth'},
               'worker':{'manifest':'fixed'},'mountpoint':str(mount),'unmount':['/sbin/umount',str(mount)],
               'underlying':{'device':1,'inode':2},'transaction':'abc'}
        records={'child.json':process,'mounted.json':lease,
                 'child-terminal.json':process|{'waited_pid':12345,'exit':0},
                 'exec-intent.json':{'schema':1,'child':process,'worker':claim['worker'],'mount':lease},
                 'worker-result.json':{'schema':1,'pid':12345,'native_children_terminal':True}}
        for name in records:(journal/name).touch()
        self.enterContext(patch('lurker_lab.suites.storage.payload_fixture.guard_owner'))
        self.enterContext(patch('lurker_lab.suites.storage.payload_fixture.root_record',side_effect=lambda path:records[path.name]))
        self.enterContext(patch('lurker_lab.suites.storage.payload_fixture.save_record'))
        self.enterContext(patch('lurker_lab.suites.storage.payload_fixture.control_process_absent',return_value=True))
        return journal,claim,records,lease

    def test_original_terminal_worker_and_unchanged_mount_retire_only_normally(self):
        journal,claim,records,lease=self.retirement_fixture()
        query=Mock(return_value={'exit':0,'stdout':'','stderr':''})
        with patch('lurker_lab.suites.storage.payload_fixture.control_mount_signature',side_effect=[lease,claim['underlying']]):
            value=retire_payload_control(journal,claim,query)
        self.assertEqual(value['state'],'retired')
        query.assert_called_once_with(claim['unmount'])
        self.assertFalse(Path(claim['mountpoint']).exists())

    def test_missing_or_foreign_terminal_proof_never_unmounts(self):
        journal,claim,records,lease=self.retirement_fixture()
        original=json.loads(json.dumps(records))
        variants=[('child-terminal.json','waited_pid',999),('child-terminal.json','exit',True),
                  ('exec-intent.json','worker',{'manifest':'foreign'}),('worker-result.json','pid',999),
                  ('worker-result.json','native_children_terminal',False)]
        for name,field,value in variants:
            records.clear();records.update(json.loads(json.dumps(original)));records[name][field]=value
            query=Mock()
            with self.assertRaises(ValueError):retire_payload_control(journal,claim,query)
            query.assert_not_called()
        self.assertTrue(Path(claim['mountpoint']).is_dir())

    def test_changed_native_mount_never_invokes_unmount(self):
        journal,claim,records,lease=self.retirement_fixture();query=Mock()
        with patch('lurker_lab.suites.storage.payload_fixture.control_mount_signature',return_value=lease|{'inode':789}):
            with self.assertRaisesRegex(ValueError,'original lease'):retire_payload_control(journal,claim,query)
        query.assert_not_called()

    def test_empty_failed_exec_needs_terminal_identity_and_complete_native_absence(self):
        journal,claim,records,lease=self.retirement_fixture()
        records.pop('worker-result.json');(journal/'worker-result.json').unlink()
        records['child-terminal.json']['exit']=125
        for name in ('worker.stdout','worker.stderr'):(journal/name).touch()
        query=Mock(return_value={'exit':0,'stdout':'','stderr':''})
        with patch('lurker_lab.suites.storage.payload_fixture.root_references',return_value={'processes':[777]}):
            with self.assertRaisesRegex(ValueError,'native users'):retire_payload_control(journal,claim,query)
        query.assert_not_called()
        with patch('lurker_lab.suites.storage.payload_fixture.root_references',return_value={'processes':[]}),patch('lurker_lab.suites.storage.payload_fixture.control_mount_signature',side_effect=[lease,claim['underlying']]):
            self.assertEqual(retire_payload_control(journal,claim,query)['state'],'retired')
        query.assert_called_once_with(claim['unmount'])

    def test_native_setuid_drop_checks_all_available_ids_and_refuses_regain(self):
        user=SimpleNamespace(pw_uid=1234,pw_gid=1235)
        for name,value in (('getuid',1234),('geteuid',1234),('getgid',1235),('getegid',1235),('getgroups',[])):
            self.enterContext(patch('os.'+name,return_value=value))
        self.enterContext(patch('os.setgroups'));self.enterContext(patch('os.setgid'))
        self.enterContext(patch('os.getresuid',None,create=True));self.enterContext(patch('os.getresgid',None,create=True))
        with patch('os.setuid',side_effect=lambda uid: (_ for _ in ()).throw(PermissionError()) if uid==0 else None) as setter:
            drop_control_user(user)
            self.assertEqual([call.args for call in setter.call_args_list],[(1234,),(0,)])
        with patch('os.setuid'),self.assertRaisesRegex(ValueError,'regain'):drop_control_user(user)
