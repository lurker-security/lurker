import builtins
import inspect
from types import SimpleNamespace
import unittest

from lurker_lab.suites.file_crypto.isolation_child import confined_child


class Executed(Exception):
    pass


class IsolationChildControls(unittest.TestCase):
    def transition(self, *, root_inode=12, regain=False, admission=b'X', maximum=256, primary=False, extra=False):
        state = {'uid': 0, 'gid': 0, 'groups': [0], 'fds': set(range(21)) | {100}, 'calls': []}
        def event(name, *values):
            state['calls'].append((name, *values))
        def close_range(first, last):
            event('close-range', first, last)
            state['fds'].difference_update(range(first, last))
        def close(descriptor):
            event('close', descriptor)
            state['fds'].remove(descriptor)
        def uid(value):
            event('uid', value)
            if value == 0 and state['uid'] != 0 and not regain:
                raise PermissionError()
            state['uid'] = value
        def gid(value):
            event('gid', value)
            state['gid'] = value
        def groups(values):
            event('groups', values)
            state['groups'] = values
        def write(descriptor, packet):
            import json
            value = json.loads(packet)
            if 'stage' in value:
                event('phase', value['stage'])
            else:
                state['proof'] = value
                event('proof', descriptor)
            return len(packet)
        def execute(path, argv, environment):
            event('exec', path)
            state['execution'] = (path, argv, environment)
            raise Executed()
        operating = SimpleNamespace(
            getuid=lambda: state['uid'], geteuid=lambda: state['uid'],
            getgid=lambda: state['gid'], getegid=lambda: state['gid'],
            getgroups=lambda: state['groups'] + ([state['gid']] if primary else []) + ([9999] if extra else []),
            getresuid=lambda: (state['uid'],)*3, getresgid=lambda: (state['gid'],)*3,
            setsid=lambda: event('session'), getpgrp=lambda: 99, tcgetpgrp=lambda fd: 99,
            dup2=lambda *args, **kwargs: event('dup', *args), tcsetpgrp=lambda *args: event('foreground', *args),
            closerange=close_range, set_inheritable=lambda *args: event('inherit', *args),
            chdir=lambda value: event('cwd', value), chroot=lambda value: event('root', value),
            stat=lambda value: SimpleNamespace(st_dev=8, st_ino=root_inode),
            umask=lambda value: event('mask', value), setgroups=groups, setgid=gid, setuid=uid,
            isatty=lambda fd: fd in (0, 1, 2), getpid=lambda: 99, getcwd=lambda: '/work',
            write=write, read=lambda *args: admission, close=close, execve=execute)
        modules = {'os': operating,
                   'resource': SimpleNamespace(RLIMIT_NOFILE=7, RLIMIT_CORE=4, RLIM_INFINITY=-1,
                                              getrlimit=lambda name: (maximum, maximum),
                                              setrlimit=lambda *args: event('limit', *args)),
                   'fcntl': SimpleNamespace(ioctl=lambda *args: event('terminal', *args)),
                   'termios': SimpleNamespace(TIOCSCTTY=123)}
        original_import = builtins.__import__
        def importer(name, *args, **kwargs):
            return modules[name] if name in modules else original_import(name, *args, **kwargs)
        namespace = {'__builtins__': dict(vars(builtins), __import__=importer)}
        exec(inspect.getsource(confined_child), namespace)
        return state, lambda: namespace['confined_child']('/owned/root', {'device': 8, 'inode': 12},
                {'uid': 1001, 'gid': 1002}, ['/usr/local/bin/lurker', '--help'], {'HOME': '/work/home'}, 10, 12, 14)

    def test_exec_requires_changed_root_removed_privilege_terminal_and_no_outside_descriptors(self):
        state, transition = self.transition()
        with self.assertRaises(Executed):
            transition()
        self.assertEqual(state['fds'], {0, 1, 2})
        self.assertEqual(state['proof']['root'], {'device': 8, 'inode': 12})
        self.assertEqual((state['proof']['uid'], state['proof']['gid'], state['proof']['groups']), (1001, 1002, []))
        self.assertEqual(state['proof']['exec_descriptors'], [0, 1, 2])
        calls = state['calls']
        self.assertLess(calls.index(('root', '.')), calls.index(('uid', 1001)))
        self.assertLess(calls.index(('uid', 1001)), calls.index(('proof', 12)))
        self.assertLess(calls.index(('close', 14)), calls.index(('exec', '/usr/local/bin/lurker')))
        self.assertTrue(all(last <= 256 for name, *values in calls if name == 'close-range' for last in [values[1]]))

    def test_changed_root_or_restorable_root_identity_never_reaches_exec_or_approval(self):
        for options, message in (({'root_inode': 13}, 'sealed identity'), ({'regain': True}, 'regain administrator')):
            state, transition = self.transition(**options)
            with self.assertRaisesRegex(ValueError, message):
                transition()
            self.assertNotIn('execution', state)
            self.assertNotIn('proof', state)

    def test_parent_must_admit_execution_after_identity_publication(self):
        for packet in (b'', b'XX', b'N'):
            state, transition = self.transition(admission=packet)
            with self.assertRaisesRegex(ValueError, 'not admitted'):
                transition()
            self.assertIn('proof', state)
            self.assertNotIn('execution', state)
            self.assertEqual(state['fds'], {0, 1, 2})

    def test_unbounded_descriptor_limit_refuses_before_native_mutations(self):
        for maximum in (-1, 2**31):
            state, transition = self.transition(maximum=maximum)
            with self.assertRaisesRegex(ValueError, 'descriptor limit'):
                transition()
            self.assertEqual(state['calls'], [])

    def test_native_primary_gid_is_allowed_but_any_supplementary_gid_refuses_exec(self):
        state, transition = self.transition(primary=True)
        with self.assertRaises(Executed):
            transition()
        self.assertEqual(state['proof']['groups'], [1002])
        self.assertEqual(state['proof']['supplementary_groups'], [])
        state, transition = self.transition(extra=True)
        with self.assertRaisesRegex(ValueError, 'administrator identity'):
            transition()
        self.assertNotIn('execution', state)
        self.assertNotIn('proof', state)
