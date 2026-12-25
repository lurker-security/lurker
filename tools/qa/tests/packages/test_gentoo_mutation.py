import ast
import json
from pathlib import Path
import tempfile
import subprocess
import sys
import unittest

from lurker_lab.suites.packages.gentoo_mutation import MUTATION_SOURCE, ROOT_MUTATE
from lurker_lab.suites.packages.gentoo_reconcile import ROOT_RECONCILE


class GentooReleaseControls(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.root, self.reference, self.lease = [base / name / ("a"*32) for name in ("journal", "repository", "work")]
        for directory in (self.root, self.reference, self.lease):
            directory.mkdir(parents=True)
        (self.reference / "candidate").write_text("package")
        self.mounts = base / "mountinfo"
        self.mounts.write_text("1 2 3 / / rw\n")
        scope = {}
        exec(MUTATION_SOURCE, scope)
        scope.update(Path=lambda name: self.mounts if name == "/proc/self/mountinfo" else Path(name),
                     root_path=lambda path, *args: self.lease.parent if str(path).endswith("/gentoo-distfiles") else path,
                     check_distdir=lambda root, ref: self.lease)
        save = scope["save_record"]
        info = self.reference.lstat()
        save(self.root/"reference-id.json", [info.st_dev, info.st_ino])
        save(self.root/"reference.json", scope["reference_inventory"](self.reference))
        save(self.root/"state.json", dict(schema=1, stage="restored", pending=None))
        self.restore = dict(action="restore", transaction=self.root.name, attempt="b"*32, stage="restored",
                            initial_restored=True, exit=0, candidate_processes=[])
        self.release = lambda **changes: scope["retire_gentoo"](self.root, self.reference, self.restore | changes)

    def test_success_retires_both_trees_once_and_keeps_the_journal(self):
        for _ in range(2):
            self.assertTrue(self.release()["grants_released"])
            self.assertFalse(self.lease.exists() or self.reference.exists())
            self.assertTrue((self.root/"state.json").exists())
        self.lease.mkdir()
        with self.assertRaisesRegex(ValueError, "retired"):
            self.release()
        self.assertTrue(self.lease.exists())

    def test_keep_both_on_failed_restore_pending_use_or_temporary_removal(self):
        for change in (dict(exit=1), dict(action="remove"), dict(initial_restored=False), dict(candidate_processes=[1])):
            self.assertNotIn("grants_released", self.release(**change))
            self.assertTrue(self.lease.exists() and self.reference.exists())

    def test_refuse_mount_or_replaced_repository_before_either_removal(self):
        self.mounts.write_text(f"1 2 3 / {self.lease}/mount rw\n")
        with self.assertRaisesRegex(ValueError, "unmounted"):
            self.release()
        self.mounts.write_text("1 2 3 / / rw\n")
        self.reference.rename(self.reference.with_name("original"))
        self.reference.mkdir()
        (self.reference / "candidate").write_text("package")
        with self.assertRaisesRegex(ValueError, "repository changed"):
            self.release()
        self.assertTrue(self.lease.exists() and self.reference.exists())


class GentooMutationControls(unittest.TestCase):
    program = ROOT_MUTATE

    def test_fixed_lifecycle_uses_only_standard_library_imports_and_python_311_syntax(self):
        tree = ast.parse(self.program, feature_version=(3, 11))
        allowed = {'datetime', 'fcntl', 'hashlib', 'json', 'os', 'pathlib', 'platform', 'pwd', 're', 'shutil', 'stat', 'subprocess', 'sys', 'tarfile', 'tempfile', 'time'}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertTrue(all(value.name.split('.')[0] in allowed for value in node.names))
            elif isinstance(node, ast.ImportFrom):
                self.assertEqual(node.level, 0)
                self.assertIn(node.module.split('.')[0], allowed)

    def test_unknown_actions_duplicate_fields_and_invalid_identities_are_refused_without_native_commands(self):
        request = {'schema': 1, 'action': 'unexpected', 'attempt': 'a'*32, 'transaction': 'b'*32, 'lock': {}}
        for data in (b'{}', b'{"schema":1,"schema":1}', json.dumps(request).encode(),
                     json.dumps({**request, 'action': 'install', 'attempt': '../escape'}).encode()):
            with self.subTest(data=data):
                result = subprocess.run([sys.executable, '-I', '-S', '-B', '-c', self.program], input=data, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, b'')
                self.assertTrue(json.loads(result.stdout)['uncertain'])


class GentooReconciliationControls(GentooMutationControls):
    program = ROOT_RECONCILE
