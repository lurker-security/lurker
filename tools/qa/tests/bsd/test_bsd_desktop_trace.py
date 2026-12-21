import unittest
from unittest.mock import patch

from lurker_lab.suites.bsd import bsd_desktop_trace
from lurker_lab.suites.bsd.bsd_desktop_trace import (bsd_exec_paths, bsd_storage_interval, freebsd_mismatch_interval,
                                                 openbsd_text_matches, root_source, separate_trace_interval, trace_interval)


class OpenBSDPathTraceTests(unittest.TestCase):
    def test_native_wrapping_preserves_the_exact_exec_path(self):
        start = '81/531 lurker-desktop CALL execve(0x1,0x2,0x3)\n'
        path = '81/531 lurker-desktop NAMI "/usr/local/\\\n\tbin/\\\n\tlurker-helper"\n'
        end = '81/531 lurker-helper RET execve JUSTRETURN\n'
        self.assertEqual(bsd_exec_paths(start + path + end, 'OpenBSD'),
                         ((start + end).rstrip(), [(1, 81, 'lurker-helper', '"/usr/local/bin/lurker-helper"')]))
        for malformed in (path.rstrip('"\n'), path.replace('\tlurker', ' lurker'), path.replace('NAMI', 'CALL')):
            with self.subTest(malformed=malformed), self.assertRaisesRegex(ValueError, 'invalid wrapped native trace'):
                bsd_exec_paths(start + malformed + end, 'OpenBSD')


class DragonFlyPathTraceTests(unittest.TestCase):
    def test_setid_policy_requires_one_valid_value_from_a_read_only_query(self):
        with (patch.object(bsd_desktop_trace, 'administrator_file', return_value=('/sbin/sysctl', 'a' * 64)),
              patch.object(bsd_desktop_trace.subprocess, 'run') as query):
            for output, error, code, expected in ((b'0\n', b'', 0, 0), (b'1\n', b'', 0, 1),
                                                  (b'1\n0\n', b'', 0, None), (b'1\n', b'error', 0, None),
                                                  (b'1\n', b'', 1, None)):
                with self.subTest(output=output, error=error, code=code):
                    query.return_value.stdout = output
                    query.return_value.stderr = error
                    query.return_value.returncode = code
                    proof = bsd_desktop_trace.dragonfly_setid_trace_policy()
                    self.assertEqual(proof['observed'], expected)
                    self.assertEqual(query.call_args.args[0], ['/sbin/sysctl', '-n', 'kern.ktrace_suid'])

    def test_a_helper_exit_cannot_replace_a_missing_setid_exec_return(self):
        trace = ('81:2 lurker-helper CALL execve(0x1,0x2,0x3)\n'
                 '81:2 lurker-helper NAMI "/usr/local/bin/sudo"\n'
                 '82:1 lurker-helper CALL exit(0)\n')
        with self.assertRaisesRegex(ValueError, 'unfinished native exec syscall'):
            bsd_exec_paths(trace, 'DragonFly')

    def test_only_the_live_installed_helper_can_reap_the_exact_setid_child_in_its_phase(self):
        helper = '/usr/local/bin/lurker-helper'
        trace = """10:1 ktrace CALL execve(0x1)
10:1 ktrace NAMI "/bin/echo"
10:1 echo RET execve 0
10:1 echo CALL exit(0)
12:1 lurker-desktop CALL execve(0x1)
12:1 lurker-desktop NAMI "/usr/local/bin/lurker-helper"
12:1 lurker-helper RET execve 0
19:1 lurker-helper CALL execve(0x1)
19:1 lurker-helper NAMI "/usr/local/bin/sudo"
12:1 lurker-helper CALL wait4(0x13,0x2,0,0)
12:1 lurker-helper RET wait4 19/0x13
12:1 lurker-helper CALL exit(0)
11:1 lurker-desktop CALL exit(0)
"""

        def check(value, enabled=True):
            return bsd_storage_interval(value, 11, [('open', 10)], helper, 'DragonFly', '/bin/echo',
                                        verify_sudo=enabled)

        self.assertEqual(check(trace)['phases'], [{'name': 'open', 'executions': 1, 'sudo_children_reaped': 1}])
        with self.assertRaises(ValueError):
            check(trace, False)
        for changed in (trace.replace('12:1 lurker-helper RET wait', '18:1 lurker-helper RET wait'),
                        trace.replace('19/0x13', '20/0x14'), trace.replace('19/0x13', '19/0x20'),
                        trace.replace('/usr/local/bin/sudo', '/tmp/sudo'),
                        trace.replace('19:1 lurker-helper', '19:1 unknown'),
                        trace.replace('wait4(0x13', 'wait4(0x14'),
                        trace.replace('wait4', 'write'), trace.replace(helper, '/tmp/lurker-helper'),
                        trace.replace('12:1 lurker-helper CALL exit(0)', ''),
                        trace.replace('12:1 lurker-helper CALL wait', '12:1 lurker-helper CALL exit(0)\n12:1 lurker-helper CALL wait'),
                        trace.replace('19:1 lurker-helper CALL execve(0x1)', '19:1 lurker-helper CALL fexecve(3)')):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                check(changed)

    def test_exec_return_can_move_to_the_original_process_first_thread(self):
        start = ('81:2 lurker-desktop CALL execve(0x1,0x2,0x3)\n'
                 '81:2 lurker-desktop NAMI "/usr/local/bin/lurker-helper"\n')
        end = '81:1 lurker-helper RET execve 0\n'
        self.assertEqual(bsd_exec_paths(start + end, 'DragonFly')[1],
                         [(1, 81, 'lurker-helper', '"/usr/local/bin/lurker-helper"')])
        for broken in (start + end.replace('81:1', '82:1'), start + end.replace('81:1', '81:3'),
                       start + start.replace('81:2', '81:3') + end, start + end.replace('execve 0', 'execve -1')):
            with self.subTest(broken=broken), self.assertRaisesRegex(ValueError, 'unpaired native exec return'):
                bsd_exec_paths(broken, 'DragonFly')


def control(shell, helper):
    return (f'{shell} 300001 ktrace CALL execve(0x1,0x2,0x3)\n'
            f'{shell} 300001 sh RET execve JUSTRETURN\n'
            f'{helper} 300002 sh CALL execve(0x4,0x5,0x6)\n'
            f'{helper} 300002 lurker-helper RET execve JUSTRETURN\n'
            f'{helper} 300002 lurker-helper CALL _exit(0)\n'
            f'{shell} 300001 sh CALL _exit(0)\n')


class FreeBSDDesktopTraceTests(unittest.TestCase):
    def setUp(self):
        self.before = control(411, 412)
        self.after = control(414, 415)
        self.body = '413 300003 lurker-desktop CALL kevent(3)\n413 300003 lurker-desktop CALL _exit(0)\n'

    def test_two_inherited_controls_and_desktop_exit(self):
        self.assertEqual(trace_interval(self.before + self.body + self.after, 413),
                         {'application_records': 2, 'application_exit_traced': True, 'control_executions': 2})

    def test_only_the_second_trace_controls_own_return_can_end_the_interval(self):
        enable_return = '414 300004 ktrace RET ktrace 0\n'
        expected = {'application_records': 2, 'application_exit_traced': True, 'control_executions': 2}
        self.assertEqual(trace_interval(self.before + self.body + enable_return + self.after, 413), expected)
        for body in (enable_return + self.body, self.body + enable_return * 2,
                     self.body + enable_return.replace('414', '416')):
            with self.subTest(body=body), self.assertRaisesRegex(ValueError, 'original desktop through exit'):
                trace_interval(self.before + body + self.after, 413)

    def test_cannot_pass_after_extra_execution_dropped_events_or_missing_exit(self):
        for body in ('', '413 300003 lurker-desktop Events dropped.\n' + self.body,
                     '413 300003 lurker-desktop CALL fexecve(3,0x1,0x2)\n' + self.body,
                     '416 300005 sh CALL _exit(0)\n' + self.body):
            with self.subTest(body=body), self.assertRaises(ValueError):
                trace_interval(self.before + body + self.after, 413)
        with self.assertRaises(ValueError):
            trace_interval(self.before + self.body + self.after.replace('JUSTRETURN', '-1'), 413)

    def test_administrator_program_is_self_contained(self):
        namespace = {}
        source = root_source('FreeBSD').rsplit('\nprint(', maxsplit=1)[0]
        exec(compile(source, '<freebsd-desktop-trace>', 'exec'), namespace)
        self.assertEqual(namespace['trace_interval'](self.before + self.body + self.after, 413)['control_executions'], 2)

    def test_native_control_requires_helper_path_from_the_exec_thread(self):
        helper = '/usr/local/bin/lurker-helper'

        def name_lookups(value, shell, child):
            return value.replace(f'{shell} 300001 sh RET execve',
                                 f'{shell} 300001 ktrace NAMI "/bin/sh"\n{shell} 300001 sh RET execve').replace(
                f'{child} 300002 lurker-helper RET execve',
                f'{child} 300002 sh NAMI "{helper}"\n{child} 300002 lurker-helper RET execve')

        before, after = name_lookups(self.before, 411, 412), name_lookups(self.after, 414, 415)
        proof = freebsd_mismatch_interval(before + self.body + after, 413, '/bin/sh', helper)
        self.assertTrue(proof['installed_helper_paths_verified'])
        for replacement in ('412 300002 sh NAMI "/tmp/lurker/lurker-helper"', f'412 300003 sh NAMI "{helper}"'):
            changed = before.replace(f'412 300002 sh NAMI "{helper}"', replacement)
            with self.subTest(replacement=replacement), self.assertRaisesRegex(ValueError, 'different pathname'):
                freebsd_mismatch_interval(changed + self.body + after, 413, '/bin/sh', helper)

    def test_storage_trace_requires_helper_path_and_exit_in_each_phase(self):
        helper = '/usr/local/bin/lurker-helper'

        def execution(pid, old_name, name, path):
            return (f'{pid} 300001 {old_name} CALL execve(0x1,0x2,0x3)\n'
                    f'{pid} 300001 {old_name} NAMI "{path}"\n'
                    f'{pid} 300001 {name} RET execve JUSTRETURN\n{pid} 300001 {name} CALL _exit(0)\n')

        first = execution(80, 'ktrace', 'true', '/usr/bin/true')
        second = execution(81, 'ktrace', 'true', '/usr/bin/true')
        opened = execution(82, 'lurker-desktop', 'lurker-helper', helper)
        closed = execution(83, 'lurker-desktop', 'lurker-helper', helper)
        markers = [('open-append', 80), ('close-append', 81)]
        proof = bsd_storage_interval(first + opened + second + closed + self.body, 413, markers, helper,
                                     'FreeBSD', '/usr/bin/true')
        self.assertEqual(proof['phases'], [{'name': phase, 'executions': 1} for phase, _ in markers])
        reused = closed.replace('83 300001 ', '82 300001 ')
        self.assertEqual(bsd_storage_interval(first + opened + second + reused + self.body, 413, markers, helper,
                                              'FreeBSD', '/usr/bin/true'), proof)
        missing_first_exit = opened.replace('82 300001 lurker-helper CALL _exit(0)\n', '')
        with self.assertRaisesRegex(ValueError, 'exit was missing before the end of open-append'):
            bsd_storage_interval(first + missing_first_exit + second + reused + self.body, 413, markers, helper,
                                 'FreeBSD', '/usr/bin/true')
        early = bsd_storage_interval(first + opened + second + self.body, 413, markers, helper,
                                     'FreeBSD', '/usr/bin/true')
        self.assertEqual(early['phases'], [{'name': 'open-append', 'executions': 1}, {'name': 'close-append', 'executions': 0}])
        self.assertTrue(early['original_processes_exited'])
        for body in (opened + first + second + closed,
                     first + opened + second + closed.replace(helper, '/tmp/lurker/lurker-helper'),
                     first + opened + second + closed.replace('83 300001 lurker-helper CALL _exit(0)\n', '')):
            with self.subTest(body=body), self.assertRaises(ValueError):
                bsd_storage_interval(body + self.body, 413, markers, helper, 'FreeBSD', '/usr/bin/true')

    def test_bsd_storage_trace_uses_native_pid_fields_exec_returns_and_exit(self):
        for system, delimiter, success in (('NetBSD', ' ', 'JUSTRETURN'), ('OpenBSD', '/', 'JUSTRETURN'),
                                           ('DragonFly', ':', '0')):
            marker, app, helper = (f'{pid}{delimiter}{thread}' for pid, thread in ((80, 80), (91, 92), (82, 82)))
            trace = (f'{marker} ktrace CALL execve(0x1,0x2,0x3)\n{marker} ktrace NAMI "/bin/echo"\n'
                     f'{marker} echo RET execve {success}\n{marker} echo CALL exit(0)\n'
                     f'{helper} lurker-desktop CALL execve(0x1,0x2,0x3)\n'
                     f'{helper} lurker-desktop NAMI "/usr/local/bin/lurker-helper"\n'
                     f'{helper} lurker-helper RET execve {success}\n{helper} lurker-helper CALL exit(0)\n'
                     f'{app} lurker-desktop CALL exit(0)\n')
            with self.subTest(system=system):
                result = bsd_storage_interval(trace, 91, [('create', 80)], '/usr/local/bin/lurker-helper',
                                              system, '/bin/echo')
                self.assertEqual(result['phases'], [{'name': 'create', 'executions': 1}])


class NetBSDDesktopTraceTests(unittest.TestCase):
    def setUp(self):
        self.before = control(411, 412).replace('_exit', 'exit')
        self.after = control(414, 415).replace('_exit', 'exit')
        self.body = '413 413 lurker-desktop CALL poll(3)\n413 413 lurker-desktop CALL exit(0)\n'

    def test_separate_controls_and_an_exit_from_the_original_desktop(self):
        self.assertEqual(separate_trace_interval(self.before, self.body, self.after, 413, 'NetBSD'),
                         {'application_records': 2, 'application_exit_traced': True, 'control_executions': 2})

    def test_missing_control_foreign_pid_and_unexpected_execution_refuse_the_trace(self):
        for before, body, after in (
                ('', self.body, self.after),
                (self.before, self.body, self.before),
                (self.before, self.body, self.after.replace('JUSTRETURN', '-1')),
                (self.before, self.body + '416 416 sh CALL exit(0)\n', self.after),
                (self.before, self.body + '413 413 lurker-desktop CALL fexecve(3)\n', self.after),
                (self.before, self.body.replace('exit', 'poll'), self.after)):
            with self.subTest(before=before, body=body, after=after), self.assertRaises(ValueError):
                separate_trace_interval(before, body, after, 413, 'NetBSD')

    def test_administrator_program_supplies_the_native_guard_and_parser(self):
        namespace = {}
        source = root_source('NetBSD').rsplit('\nprint(', maxsplit=1)[0]
        exec(compile(source, '<netbsd-desktop-trace>', 'exec'), namespace)
        self.assertEqual(namespace['TRACE_SYSTEM'], 'NetBSD')
        self.assertIn('boot_identity', namespace)
        self.assertEqual(namespace['separate_trace_interval'](self.before, self.body, self.after, 413, 'NetBSD')['control_executions'], 2)


class DragonFlyDesktopTraceTests(unittest.TestCase):
    @staticmethod
    def control(shell, helper):
        records = control(shell, helper).replace(' 300001 ', ':1 ').replace(' 300002 ', ':1 ')
        return records.replace(' JUSTRETURN', ' 0').replace('_exit', 'exit')

    def test_pid_thread_prefix_and_native_zero_exec_return(self):
        before = self.control(411, 412)
        after = self.control(414, 415)
        body = '413:1 lurker-desktop CALL poll(3)\n413:2 lurker-desktop CALL exit(0)\n'
        self.assertEqual(separate_trace_interval(before, body, after, 413, 'DragonFly'),
                         {'application_records': 2, 'application_exit_traced': True, 'control_executions': 2})
        with self.assertRaisesRegex(ValueError, 'control did not execute and exit'):
            separate_trace_interval(before.replace('RET execve 0', 'RET execve -1'), body, after, 413, 'DragonFly')
        with self.assertRaisesRegex(ValueError, 'invalid native trace'):
            separate_trace_interval(before, body.replace('413:2', '413.2'), after, 413, 'DragonFly')


class OpenBSDDesktopTraceTests(unittest.TestCase):
    def test_pid_thread_prefix_and_native_justreturn(self):
        before = control(411, 412).replace(' 300001 ', '/301 ').replace(' 300002 ', '/302 ').replace('_exit', 'exit')
        after = control(414, 415).replace(' 300001 ', '/303 ').replace(' 300002 ', '/304 ').replace('_exit', 'exit')
        body = '413/305 lurker-desktop CALL poll(3)\n413/306 lurker-desktop CALL exit(0)\n'
        proof = separate_trace_interval(before, body, after, 413, 'OpenBSD')
        self.assertEqual(proof, {'application_records': 2, 'application_exit_traced': True, 'control_executions': 2})
        with self.assertRaisesRegex(ValueError, 'original desktop'):
            separate_trace_interval(before, body + '413/306 lurker-desktop CALL execve(0x1)\n', after, 413, 'OpenBSD')

    def test_fstat_requires_the_exact_text_vnode(self):
        header = 'USER CMD PID FD MOUNT INUM MODE R/W SZ|DV NAME\n'
        app = '/usr/local/bin/lurker-desktop'
        row = f'labqa lurker-desktop 413 text / 121 -r-xr-xr-x r 12768688 {app}\n'
        self.assertTrue(openbsd_text_matches(header + row, '413', app, 121))
        for output in (header, header + row.replace('text', '3'), header + row.replace('413', '415'),
                       header + row.replace('121', '123'), header + row + row):
            with self.subTest(output=output):
                self.assertFalse(openbsd_text_matches(output, '413', app, 121))
