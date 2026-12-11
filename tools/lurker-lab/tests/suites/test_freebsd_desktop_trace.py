import unittest

from lurker_lab.suites.freebsd_desktop_trace import ROOT_SOURCE, trace_interval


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
        source = ROOT_SOURCE.rsplit('\nprint(', maxsplit=1)[0]
        exec(compile(source, '<freebsd-desktop-trace>', 'exec'), namespace)
        self.assertEqual(namespace['trace_interval'](self.before + self.body + self.after, 413)['control_executions'], 2)
