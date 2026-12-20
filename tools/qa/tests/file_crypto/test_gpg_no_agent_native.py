"""Explicit native GnuPG controls. These do not qualify an installed product."""

from datetime import timedelta
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import sys
import tempfile
from lurker_lab.common.scratch import scratch_root
import unittest

from lurker_lab.common.records import atomic_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.terminal import execute_terminal


PRIVATE_STDIN = 'import os,sys;fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW);os.dup2(fd,0);os.close(fd);os.umask(0o077);os.execv(sys.argv[2],sys.argv[2:])'


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class GnuPGNoAgentControls(unittest.TestCase):
    def test_private_symmetric_round_trip_without_an_agent_or_operator_keyring(self):
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        self.assertEqual(set(tools), {'gpg'})
        gpg = tools['gpg']
        self.assertTrue(Path(gpg).is_absolute() and os.access(gpg, os.X_OK))
        # Short native socket paths also make unintended socket creation observable.
        root = Path(tempfile.mkdtemp(prefix='ll-gpg-test-', dir=scratch_root()))
        retained = False
        try:
            archive = root / 'tools.zip'
            packaged = package_tools(archive)
            home = root / 'home'
            home.mkdir(mode=0o700)
            keyring = home / 'keyring'
            keyring.mkdir(mode=0o700)
            source, key, cipher, restored = [root / name for name in ('input', 'passphrase', 'cipher.gpg', 'restored')]
            payload = b'Public GnuPG no-agent control.\n' * 10
            atomic_bytes(source, payload)
            secret = secrets.token_urlsafe(32).encode('ascii')
            atomic_bytes(key, secret + b'\n')
            environment = {'HOME': str(home), 'PATH': '/usr/bin:/bin', 'TMPDIR': str(root)}
            base = [gpg, '--no-options', '--homedir', str(keyring), '--no-autostart', '--batch', '--no-tty',
                    '--no-symkey-cache', '--pinentry-mode', 'loopback', '--passphrase-fd', '0']
            commands = [base + ['--cipher-algo', 'AES256', '--s2k-mode', '3', '--s2k-digest-algo', 'SHA512',
                                '--s2k-count', '65011712', '--compress-algo', 'none', '--output', str(cipher), '--symmetric', str(source)],
                        base + ['--output', str(restored), '--decrypt', str(cipher)]]
            for number, command in enumerate(commands):
                result = execute_terminal([sys.executable, '-c', PRIVATE_STDIN, str(key), *command], root, environment,
                    root / ('operation-' + str(number)), 15, utc_text(utc_now() + timedelta(seconds=20)), prompts=[], credentials=[],
                    python=sys.executable, tools_archive=archive, tools_sha256=packaged['sha256'], withhold_output=True,
                    diagnostics={'agent-unavailable': 'no gpg-agent running', 'connection-failed': "can't connect to the agent"})
                retained = retained or result['retained']
                self.assertEqual((result['status'], result['exit'], result['retained']), ('completed', 0, False), result['diagnostics'])
            self.assertEqual(restored.read_bytes(), payload)
            self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o600)
            self.assertFalse(any(stat.S_ISSOCK(path.lstat().st_mode) for path in keyring.rglob('*')))
            for path in root.glob('operation-*/*'):
                if path.is_file():
                    self.assertNotIn(secret, path.read_bytes())
        finally:
            retained = retained or any(stat.S_ISSOCK(path.lstat().st_mode) for path in root.rglob('*'))
            if not retained:
                shutil.rmtree(root)
