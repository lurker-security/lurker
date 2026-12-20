"""Opt-in native agent lifecycle controls; no installed Lurker artifact is used."""

from datetime import timedelta
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
from lurker_lab.common.scratch import scratch_root
from types import SimpleNamespace
import unittest
from urllib.parse import unquote

from lurker_lab.common.source import package_tools
from lurker_lab.common.commands import execute, utc_now, utc_text
from lurker_lab.suites.file_crypto.gpg_agent import GnuPGAgentScope
from lurker_lab.suites.file_crypto.gpg_agent_paths import admit_socket, remove_empty_socket_directory


@unittest.skipUnless(os.environ.get('LURKER_LAB_GPG_TOOLS'), 'native GnuPG tools were not explicitly assigned')
class NativeGnuPGAgentControls(unittest.TestCase):
    def test_two_native_agents_have_distinct_owned_children_and_independent_normal_shutdown(self):
        tools = json.loads(Path(os.environ['LURKER_LAB_GPG_TOOLS']).read_text())
        directory = Path(tools['gpg']).resolve().parent
        agent, gpgconf = directory / 'gpg-agent', directory / 'gpgconf'
        self.assertTrue(os.access(agent, os.X_OK) and os.access(gpgconf, os.X_OK))
        root = Path(tempfile.mkdtemp(prefix='ll-gn-', dir=scratch_root())).resolve()
        scopes, namespaces = [], []
        clean = True
        try:
            archive = root / 'tools.zip'
            packaged = package_tools(archive)
            inputs = SimpleNamespace(tools={'python': sys.executable}, tools_archive=archive, tools_sha256=packaged['sha256'])
            environment = {'HOME': str(root), 'PATH': '/usr/bin:/bin', 'TMPDIR': str(root)}
            deadline = utc_text(utc_now() + timedelta(seconds=90))
            for name in ('alice', 'bob'):
                home = root / name
                home.mkdir(mode=0o700)
                query = execute([str(gpgconf), '--homedir', str(home), '--list-dirs', 'agent-socket'], root, environment,
                                root / (name + '-socket-query'), 10, deadline)
                clean = clean and not query['retained']
                self.assertEqual((query['status'], query['exit']), ('completed', 0))
                path = Path(unquote(Path(query['log']).read_text().strip()))
                namespace = admit_socket(home, path)
                namespaces.append(namespace)
                scope = GnuPGAgentScope(root / (name + '-scope'), inputs, str(agent), namespace, environment, round_deadline=deadline)
                scopes.append(scope)
                self.assertTrue(scope.ready['ready'], str(root))
                self.assertTrue(scope.live())
            self.assertNotEqual(scopes[0].ready['agent']['pid'], scopes[1].ready['agent']['pid'])
            self.assertTrue(scopes[0].close()['clean'], str(root))
            self.assertTrue(scopes[1].live())
            self.assertTrue(scopes[1].close()['clean'], str(root))
            for scope in scopes:
                self.assertEqual(scope.process.returncode, 0)
                self.assertFalse(scope.live())
        finally:
            for scope in scopes:
                if scope.process.poll() is None:
                    result = scope.close()
                    clean = clean and result.get('clean') is True
                clean = clean and scope.process.poll() is not None
            if clean:
                for namespace in namespaces:
                    clean = remove_empty_socket_directory(namespace) and clean
            if clean:
                shutil.rmtree(root)
