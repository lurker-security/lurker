"""Run a scoped process observer control on an assigned macOS test host."""

from lurker_lab.common.scratch import scratch_root
import os
from pathlib import Path
import platform
import select
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time
import unittest

from lurker_lab.suites.macos.macos_helper_observer import MacHelperObserver


APPLICATION = '''\
#include <spawn.h>
#include <stdio.h>
#include <sys/wait.h>

extern char **environ;

int main(int argc, char **argv) {
    if (argc != 2) return 10;
    while (getchar() == 'r') {
        pid_t child;
        int status;
        if (posix_spawn(&child, argv[1], NULL, NULL, argv + 1, environ)) return 11;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 12;
        putchar('0');
        fflush(stdout);
    }
    return 0;
}
'''


@unittest.skipUnless(platform.system() == 'Darwin' and os.environ.get('LURKER_LAB_NATIVE_MAC_HELPER') == '1',
                     'an assigned macOS test host is required')
class MacHelperObserverNativeTest(unittest.TestCase):
    def test_two_native_helper_phases_and_original_exit(self):
        with TemporaryDirectory(prefix='lurker-mac-helper-', dir=scratch_root()) as directory:
            root = Path(directory)
            desktop, helper = root / 'lurker-desktop', root / 'lurker-helper'
            subprocess.run(['/usr/bin/clang', '-x', 'c', '-', '-o', str(desktop)], input=APPLICATION,
                           text=True, check=True, timeout=30)
            shutil.copy('/usr/bin/true', helper)
            unrelated = shutil.copy('/usr/bin/true', root / 'unrelated')
            phases = []
            with MacHelperObserver(desktop, helper, 20) as observer:
                time.sleep(0.5)
                with subprocess.Popen([desktop, helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
                    for name in ('first', 'second'):
                        start = observer.mark()
                        child.stdin.write(b'r')
                        child.stdin.flush()
                        subprocess.run([unrelated], check=True, timeout=5)
                        self.assertTrue(select.select([child.stdout], [], [], 5)[0])
                        self.assertEqual(child.stdout.read(1), b'0')
                        phases.append((name, start, observer.mark()))
                    child.stdin.close()
                    self.assertEqual(child.wait(timeout=5), 0)
                self.assertEqual(observer.finish(child.pid, phases), {
                    'phases': [{'name': 'first', 'executions': 1}, {'name': 'second', 'executions': 1}],
                    'helper_processes_exited': 2,
                })
                self.assertEqual(len(observer.events), 5)
