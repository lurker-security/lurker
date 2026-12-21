"""Use a synthetic CLI to check A02 decisions and publication."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.suites.cases import Case
from lurker_lab.suites.interfaces import cli_actions as actions
from lurker_lab.suites.schema import plan_row


CLI = r'''import os,sys
from pathlib import Path
action, *args = sys.argv[1:]
print('private-test-content', file=sys.stderr)
if action == 'session':
    if not args:
        print('No active sessions.')
    elif args == ['list', '--json']:
        print('[]')
    elif args == ['status', str(Path.cwd() / 'payload' / 'absent'), '--json']:
        print('lurker: Target is untracked.')
        sys.exit(1)
    else:
        sys.exit(99)
elif action in ('scramble', 'shred'):
    path = Path(args[0])
    assert path.parent == Path.cwd() / 'payload'
    if path.is_symlink() or path.stat().st_nlink != 1:
        print('Choose one regular file without symbolic or additional hard links.')
        sys.exit(1)
    assert sys.stdin.isatty()
    if input('Type the action name to continue: ') != action:
        print('Cancelled.')
        sys.exit(1)
    path.write_bytes(path.read_bytes()[::-1])
    if action == 'shred':
        path.unlink()
        print('File overwritten, verified and deleted.')
    else:
        print('File overwritten and verified.')
else:
    sys.exit(99)
'''


AGE = r'''import json,sys
from pathlib import Path
action, method_flag, method, *args = sys.argv[1:]
assert method_flag == '--method' and method == 'age'
def option(name):
    return Path(args[args.index('--' + name) + 1])
def key():
    return option('private-key').read_bytes().removeprefix(b'private-test-content')
def reject(reason):
    print('lurker: ' + reason)
    sys.exit(1)
if action in ('generateKeyPair', 'recipientExport'):
    out = option('output')
    if out.exists():
        reject('Choose a new output file.')
    if action == 'generateKeyPair':
        out.write_bytes(b'private-test-content' + out.stem.encode())
    else:
        out.write_bytes(b'age1pq1' + key())
    print('Key material written.')
elif action == 'check' and '--recipient' in args:
    if not option('recipient').read_bytes().endswith(key()):
        reject('Age identity does not match recipient.')
    print('Key validation passed.')
elif action == 'metadataDump':
    assert '--json' in args
    print(json.dumps(dict(bytes=Path(args[-1]).stat().st_size, method=method, verified=False,
                          header={'armor': False, 'passphrase': False})))
elif action in ('encrypt', 'recipientSet'):
    source, dest = map(Path, args[-2:])
    data = source.read_bytes()
    if action == 'recipientSet':
        assert data.startswith(key())
        data = data.split(b':', 1)[1]
    dest.write_bytes(option('recipient').read_bytes()[7:] + b':' + data)
    print(action + ' complete.')
elif action in ('check', 'decrypt'):
    cipher = Path(args[-1 if action == 'check' else -2])
    recipient, data = cipher.read_bytes().split(b':', 1)
    if recipient != key():
        reject('Decrypting age file: wrong identity')
    if action == 'decrypt':
        Path(args[-1]).write_bytes(data)
        print('decrypt complete.')
    else:
        print('File authenticated.')
else:
    sys.exit(99)
'''


def row(recipe):
    fields = {name: recipe[name] for name in ("host", "id", "key", "suite", "requires")}
    return plan_row(fields | {"recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest(),
                              "assertions": [item["id"] for item in recipe["assertions"]]})


class ActionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        cls.archive = Path(temporary.name) / "tools.zip"
        cls.archive_sha256 = package_tools(cls.archive)["sha256"]

    def execute(self, variant, script=CLI, *, idle=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        program = root / "synthetic-cli"
        program.write_text("#!" + sys.executable + "\n" + script)
        program.chmod(0o700)
        inputs = SimpleNamespace(tools={"python": sys.executable}, tools_archive=self.archive,
                                 tools_sha256=self.archive_sha256, environment={"PATH": "/usr/bin:/bin"})
        recipe = next(item for item in actions.cli_action_recipes("opensuse") if item["parameters"]["variant"] == variant)
        plan = {"round": "synthetic", "deadline": utc_text(utc_now() + timedelta(minutes=1))}
        case = Case(plan, row(recipe), recipe, "1" * 64, root / "results", root / "work", "2" * 64)
        identity = SimpleNamespace(host_id="opensuse", system="Linux", uid=os.geteuid())

        def installed(current, state):
            current.check("installed-artifact-match", True)
            return str(program)

        with patch.object(actions, "installed_candidate", side_effect=installed), \
                patch.object(actions, "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}), \
                patch.object(actions, "_idle_sessions", return_value=idle):
            result = case.run(lambda current: actions.cli_actions(current, inputs, identity, {}))
        self.assertEqual(result["cleanup"], "clean")
        self.assertFalse(any((case.work / name).exists() for name in ("payload", "tmp", "home")))
        for directory in (case.work, case.result_root):
            for path in directory.rglob("*"):
                if path.is_file():
                    self.assertNotIn(b"private-test-content", path.read_bytes())
        return result

    def test_recipes_are_bound_to_installed_cli_on_all_hosts(self):
        for host in HOST_IDS:
            recipes = actions.cli_action_recipes(host)
            self.assertEqual(len({row(recipe)["key"] for recipe in recipes}), len(recipes))
            for recipe in recipes:
                self.assertEqual(recipe["host"], host)
                self.assertEqual(recipe["requires"], [actions.key_for(host, "B05")])
                self.assertEqual(recipe["artifact_kind"], "installed")
                self.assertEqual(recipe["key"].split("/")[6:8], ["login-user", "cli"])
        with self.assertRaises(ValueError):
            actions.cli_action_recipes("unregistered")

    def test_sessions_on_idle_host(self):
        self.assertEqual(self.execute("session")["status"], "PASS")

    def test_sessions_do_not_reconcile_an_active_directory(self):
        result = self.execute("session", "raise AssertionError()", idle=False)
        self.assertEqual((result["status"], len(result["steps"])), ("BLOCKED", 1))

    def test_unexpected_session_list_fails(self):
        result = self.execute("session", CLI.replace("print('[]')", "print('{}')"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "list-json"))

    def test_scramble_and_shred_with_confirmation(self):
        for variant in ("scramble", "shred"):
            with self.subTest(variant=variant):
                self.assertEqual(self.execute(variant)["status"], "PASS")

    def test_deletion_without_overwrite_fails(self):
        result = self.execute("shred", CLI.replace("path.write_bytes(path.read_bytes()[::-1])", "pass"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "contents-overwritten"))

    def test_scramble_must_keep_the_original_inode(self):
        changed = CLI.replace("path.write_bytes(path.read_bytes()[::-1])",
                              "data = path.read_bytes()[::-1]; path.write_bytes(data); path.unlink(); path.write_bytes(data)")
        result = self.execute("scramble", changed)
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "file-kept"))

    def test_recipient_replacement_preserves_original_message(self):
        self.assertEqual(self.execute("age-recipients", AGE)["status"], "PASS")

    def test_old_recipient_must_lose_access_to_the_copy(self):
        result = self.execute("age-recipients", AGE.replace("if recipient != key():", "if False:"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "reject-old"))

    def test_broken_metadata_claim_fails(self):
        result = self.execute("age-recipients", AGE.replace("verified=False", "verified=True"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unverified-metadata"))


if __name__ == "__main__":
    unittest.main()
