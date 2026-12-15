import unittest
from unittest.mock import patch

from lurker_lab.suites.linux.linux_process_identity import (decode_linux_process_stat,decode_linux_process_status,
                                                      linux_original_process_absence)


class LinuxProcessIdentityControls(unittest.TestCase):
    def stat(self,state='S',birth=700):
        values=[state,'11','73','73']+['0']*15+[str(birth)]
        return b'73 (private ) command\nname) '+' '.join(values).encode()+b'\n'

    def test_comm_parentheses_and_newlines_do_not_shift_kernel_birth_or_publish_the_name(self):
        result=decode_linux_process_stat(self.stat(),73)
        self.assertEqual(result,{'pid':73,'state':'S','ppid':11,'process_group':73,'session':73,'start_ticks':700})
        self.assertNotIn('private',str(result))

    def test_wrong_pid_short_or_malformed_stat_fields_refuse(self):
        for raw in (self.stat().replace(b'73 (',b'74 (',1),b'73 (private) S 1 2',self.stat(birth=0),self.stat(state='?')):
            with self.assertRaises(ValueError):decode_linux_process_stat(raw,73)

    def test_credential_snapshot_requires_real_effective_saved_and_filesystem_ids(self):
        raw=b'Name:\tprivate-name\nPid:\t73\nTgid:\t73\nUid:\t1000 1000 1000 1000\nGid:\t100 100 100 100\n'
        self.assertEqual(decode_linux_process_status(raw,73),{'uids':[1000]*4,'gids':[100]*4})
        for value in (raw+b'Uid:\t0 0 0 0\n',raw.replace(b'1000 1000 1000 1000',b'1000 1000'),raw.replace(b'Tgid:\t73',b'Tgid:\t74')):
            with self.assertRaises(ValueError):decode_linux_process_status(value,73)

    def test_absence_requires_original_boot_and_birth_and_does_not_treat_a_zombie_as_absent(self):
        original={'system':'Linux','birth_authority':'proc-start-ticks','boot':'original-boot','pid':73,'start_ticks':700}
        module='lurker_lab.suites.linux.linux_process_identity.'
        with patch(module+'linux_process_boot',return_value='original-boot'),patch(module+'linux_process_stat') as stat:
            stat.return_value={'start_ticks':700,'state':'Z'}
            self.assertFalse(linux_original_process_absence(original)['original_absent'])
            stat.return_value={'start_ticks':701,'state':'S'}
            self.assertEqual(linux_original_process_absence(original)['state'],'replaced')
            stat.side_effect=FileNotFoundError()
            self.assertEqual(linux_original_process_absence(original)['state'],'absent')
            for error in (PermissionError(),ValueError('unreadable metadata')):
                stat.side_effect=error
                with self.assertRaises(type(error)):linux_original_process_absence(original)
        with patch(module+'linux_process_boot',return_value='different-boot'):
            with self.assertRaises(ValueError):linux_original_process_absence(original)
