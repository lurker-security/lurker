"""Use a synthetic CLI to check A02 decisions and publication."""

from datetime import timedelta
import hashlib
import os
from pathlib import Path
import subprocess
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
if action != 'session' or args[:1] == ['status']:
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
    path = Path(args[0]).absolute()
    assert path.parent == Path.cwd() / 'payload'
    if path.is_symlink() or path.stat().st_nlink != 1:
        assert os.ttyname(0) == os.ttyname(1)
        print('Choose one regular file without symbolic or additional hard links.')
        sys.exit(1)
    import termios
    assert sys.stdin.isatty()
    assert not termios.tcgetattr(0)[3] & (termios.ECHO | termios.ECHONL)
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


OPENSSL = r'''import sys
from pathlib import Path
command, *args = sys.argv[1:]
if command == 'version':
    print('OpenSSL 3.5.0 synthetic')
elif command == 'req':
    key = Path(args[args.index('-keyout') + 1])
    key.write_bytes(b'private-test-content' + key.stem.encode())
    Path(args[args.index('-out') + 1]).write_bytes(b'-----BEGIN CERTIFICATE-----' + key.stem.encode())
else:
    sys.exit(99)
'''


FILES = r'''import getpass,json,os,subprocess,sys
from pathlib import Path
action, method_flag, method, *args = sys.argv[1:]
assert method_flag == '--method' and method in ('age', 'openssl', 'gnupg')
cms = method == 'openssl'
gpg = method == 'gnupg'
if gpg:
    first = Path(os.environ['HOME']).name == 'alice'
    fingerprint = ('A' if first else 'B') * 40
    packet = b'\xc1\x0b\x03' + fingerprint[:8].encode() + b'\x01x'
if cms:
    provider = Path.cwd() / 'cms-tools' / 'openssl'
    subprocess.run([provider, 'version'], check=True, stdout=subprocess.DEVNULL)
def option(name):
    return Path(args[args.index('--' + name) + 1])
def key():
    if gpg:
        return b'old' if first else b'new'
    return option('private-key').read_bytes().removeprefix(b'private-test-content')
def reject(reason):
    print('lurker: ' + reason)
    sys.exit(1)
if action == 'benchmark':
    assert method == 'age' and args == ['--json']
    print(json.dumps([dict(method=method, host='linux', seconds=2.0, MiB_per_second=4.0,
                           workload='4 MiB round trip including setup and verification')]))
elif action in ('generateKeyPair', 'recipientExport'):
    out = option('output')
    if out.exists():
        reject('Choose a new output file.')
    if action == 'generateKeyPair' and cms:
        value = getpass.getpass('New passphrase: ')
        assert getpass.getpass('Confirm new passphrase: ') == value
        out.write_bytes(b'-----BEGIN ENCRYPTED PRIVATE KEY-----' + value.encode())
    elif action == 'generateKeyPair':
        out.write_bytes(b'private-test-content' + out.stem.encode())
    elif cms:
        out.write_bytes(option('certificate').read_bytes())
    elif gpg:
        assert args[0] == fingerprint
        out.write_bytes(b'-----BEGIN PGP PUBLIC KEY BLOCK-----' + key())
    else:
        out.write_bytes(b'age1pq1' + key())
    print('Recipient exported.' if gpg else 'Key material written.')
elif action == 'check' and '--recipient' in args:
    if gpg:
        assert str(option('private-key')) == fingerprint
        if str(option('recipient')) != fingerprint:
            reject('Fingerprint mismatch.')
    elif not option('recipient').read_bytes().endswith(key()):
        reject('Private key does not match certificate.' if cms else 'Age identity does not match recipient.')
    print('Key validation passed.')
elif action == 'check' and len(args) == 2:
    if not option('private-key').read_bytes().endswith(getpass.getpass('Passphrase: ').encode()):
        reject('openssl failed (1)')
    print('Key validation passed.')
elif action == 'metadataDump':
    assert '--json' in args
    header = {'encoding': 'DER', 'aes256gcm': True} if cms else {'armor': False, 'passphrase': False}
    if gpg:
        header = {'packets': ['pubkey enc', 'encrypted data']}
    print(json.dumps(dict(bytes=Path(args[-1]).stat().st_size, method=method, verified=False,
                          header=header)))
elif action == 'encrypt' and gpg and str(option('recipient')) == fingerprint:
    data = Path(args[-2]).read_bytes()
    Path(args[-1]).write_bytes(packet + b'\xd2\xff' + (len(data)+1).to_bytes(4, 'big') + b'\x01' + data)
    print('encrypt complete.')
elif action == 'recipientSet' and '--add' in args:
    assert str(option('recipient')) == 'B' * 40
    added = packet.replace(b'A' * 8, b'B' * 8)
    Path(args[-1]).write_bytes(added + Path(args[-2]).read_bytes())
    print('Recipients added.')
elif action == 'decrypt' and gpg and Path(args[-2]).name == 'added':
    data = Path(args[-2]).read_bytes()
    assert packet in data
    Path(args[-1]).write_bytes(data.split(b'\xd2\xff', 1)[1][5:])
    print('decrypt complete.')
elif action in ('encrypt', 'recipientSet'):
    source, dest = map(Path, args[-2:])
    data = source.read_bytes()
    if action == 'recipientSet':
        assert data.startswith(key())
        data = data.split(b':', 1)[1]
    dest.write_bytes(option('recipient').read_bytes()[-3:] + b':' + data)
    print(action + ' complete.')
elif action in ('check', 'decrypt'):
    cipher = Path(args[-1 if action == 'check' else -2])
    recipient, data = cipher.read_bytes().split(b':', 1)
    if recipient != key():
        if gpg:
            reject('GnuPG could not find a matching private key.')
        reject('OpenSSL CMS failed (1)' if cms else 'Decrypting age file: wrong identity')
    if action == 'decrypt':
        Path(args[-1]).write_bytes(data)
        print('decrypt complete.')
    else:
        print('File authenticated.')
elif action in ('signatureCreate', 'signatureVerify'):
    source, sig = map(Path, args[-2:])
    signer = option('signer').stem.encode()
    data = source.read_bytes()
    if action == 'signatureCreate':
        assert (fingerprint.encode() if gpg else key()) == signer
        sig.write_bytes(signer + data)
        print('Signature created.')
    else:
        if gpg and signer != fingerprint.encode():
            reject('Unexpected signer.')
        assert gpg or option('ca-file').is_file()
        if sig.read_bytes() != signer + data:
            reject('gpg failed (1)' if gpg else 'openssl failed (1)')
        print('Signature verified.')
else:
    sys.exit(99)
'''


class PrivateKeyrings:

    def __init__(self, case, inputs):
        self.profiles = {"alice": {"fingerprint": "A" * 40}, "bob": {"fingerprint": "B" * 40}}
        self.public = {"bob": case.work / "payload" / "bob.pub"}
        self.realms = {}
        for person in self.profiles:
            home = case.work / "home" / person
            home.mkdir(mode=0o700)
            self.realms[person] = SimpleNamespace(environment={"HOME": str(home)}, observation=self.observation)

    def observation(self):
        return {"valid": True, "all_confined": True, "all_match": True, "autostart_disabled": True}

    def prepare(self):
        return {"root_private": True, "agents_live": True, "private_keys": True, "distinct": True}

    def native(self, person):
        return ["synthetic", person]

    def command(self, label, argv, environment, *, output=None):
        assert environment == self.realms["alice"].environment
        assert label == "import-bob"
        assert argv == ["synthetic", "alice", "--import", self.public["bob"]]

    def close(self):
        return {"clean": True}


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

    def execute(self, variant, script=CLI, *, provider=True):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        program = root / "synthetic-cli"
        program.write_text("#!" + sys.executable + "\n" + script)
        program.chmod(0o700)
        inputs = SimpleNamespace(tools={"python": sys.executable}, tools_archive=self.archive,
                                 tools_sha256=self.archive_sha256, environment={"PATH": "/usr/bin:/bin"},
                                 native_providers={})
        if variant.startswith("openssl-") and provider:
            executable = root / "openssl"
            executable.write_text("#!" + sys.executable + "\n" + OPENSSL)
            executable.chmod(0o700)
            inputs.tools["openssl"] = str(executable)
            inputs.native_providers["file.cms-shared"] = {
                "executable": str(executable), "library": {"path": str(executable), "version": "3.5.0",
                "sha256": hashlib.sha256(executable.read_bytes()).hexdigest()}}
        if variant.startswith("gnupg-") and provider:
            inputs.tools["gpg"] = str(program)
        recipe = next(item for item in actions.cli_action_recipes("opensuse") if item["parameters"]["variant"] == variant)
        plan = {"round": "synthetic", "deadline": utc_text(utc_now() + timedelta(minutes=1))}
        case = Case(plan, row(recipe), recipe, "1" * 64, root / "results", root / "work", "2" * 64)
        identity = SimpleNamespace(host_id="opensuse", system="Linux", uid=os.geteuid())

        def installed(current, state):
            current.check("installed-artifact-match", True)
            return str(program)

        with patch.object(actions, "installed_candidate", side_effect=installed), \
                patch.object(actions, "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}), \
                patch.object(actions, "GnuPGRecipients", PrivateKeyrings), \
                patch.object(actions, "secrets", SimpleNamespace(token_urlsafe=lambda _: "private-test-content")), \
                patch("lurker_lab.suites.storage.storage_inventory.PlatformAdapter.session_tracking",
                      side_effect=AssertionError("A02 must use the CLI")):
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

    def test_populated_session_lists_stay_private(self):
        rows = [{"state": "Mounted", "kind": "Directory", "method": "CryFS",
                 "source_path": "/private-test-content with spaces", "mountpoint": "/private-test-content sudo"},
                {"state": "Opened (Suspended)", "kind": "Vault", "method": "LUKS2",
                 "source_path": "/private-test-content.img", "mountpoint": None}]
        text = ("STATE               KIND       METHOD       SOURCE  MOUNTPOINT\n"
                "Mounted             Directory  CryFS        /private-test-content with spaces  /private-test-content sudo\n"
                "Opened (Suspended)  Vault      LUKS2        /private-test-content.img  —")
        script = CLI.replace("'No active sessions.'", repr(text)).replace("'[]'", repr(json_bytes(rows).decode()))
        self.assertEqual(self.execute("session", script)["status"], "PASS")
        rows[0]["mountpoint"] = None
        malformed = script.replace("Mounted", "Opened", 1)
        self.assertEqual(self.execute("session", malformed)["steps"][-1]["id"], "list-text")
        malformed = CLI.replace("'[]'", repr(json_bytes(rows).decode()))
        self.assertEqual(self.execute("session", malformed)["steps"][-1]["id"], "list-json")

    def test_session_list_accepts_an_open_mapper_without_a_known_source(self):
        row = dict(state="Opened", kind="Vault", method="unknown", source_path=None,
                   mapper_path="/dev/mapper/lurker_private-test-content", mountpoint=None)
        text = ("STATE               KIND       METHOD       SOURCE  MOUNTPOINT\n"
                "Opened              Vault      unknown      /dev/mapper/lurker_private-test-content  —")
        script = CLI.replace("'No active sessions.'", repr(text))
        valid = script.replace("'[]'", repr(json_bytes([row]).decode()))
        self.assertEqual(self.execute("session", valid)["status"], "PASS")
        row["mapper_path"] = "relative"
        invalid = script.replace("'[]'", repr(json_bytes([row]).decode()))
        self.assertEqual(self.execute("session", invalid)["steps"][-1]["id"], "list-json")

    def test_unknown_session_requires_the_exact_refusal(self):
        result = self.execute("session", CLI.replace("Target is untracked.", "Something went wrong."))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "status-unknown"))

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

    def test_confirmation_refuses_a_new_target_before_it_runs_the_program(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "payload").mkdir(mode=0o700)
            path = root / "payload" / "target"
            actions.atomic_bytes(path, b"first")
            original = path.stat()
            actions.atomic_bytes(path, b"other")
            result = subprocess.run([sys.executable, "-c", actions._PUBLIC_ANSWER, "shred", "not-installed",
                                     "shred", "payload/target", str(original.st_dev), str(original.st_ino),
                                     str(original.st_size)], cwd=root, timeout=5)
            self.assertEqual(result.returncode, 126)
            self.assertEqual(path.read_bytes(), b"other")

    def test_scramble_must_keep_the_original_inode(self):
        changed = CLI.replace("path.write_bytes(path.read_bytes()[::-1])",
                              "data = path.read_bytes()[::-1]; path.write_bytes(data); path.unlink(); path.write_bytes(data)")
        result = self.execute("scramble", changed)
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "file-kept"))

    def test_recipient_replacement_preserves_original_message(self):
        for method in ("age", "openssl", "gnupg"):
            with self.subTest(method=method):
                self.assertEqual(self.execute(method + "-recipients", FILES)["status"], "PASS")

    def test_old_recipient_must_lose_access_to_the_copy(self):
        result = self.execute("age-recipients", FILES.replace("if recipient != key():", "if False:"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "reject-old"))

    def test_packet_observation_has_only_fixed_classes(self):
        header = {"packets": ["pubkey enc", "private-test-content", {"name": "private-test-content"}]}
        self.assertEqual(actions.packet_types({"header": header}), ["pubkey enc", "other", "other"])
        self.assertIsNone(actions.packet_types({"header": {"packets": ["marker"] * 33}}))
        self.assertIsNone(actions.packet_types(None))

    def test_broken_metadata_claim_fails(self):
        result = self.execute("age-recipients", FILES.replace("verified=False", "verified=True"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unverified-metadata"))
        self.assertIs(result["steps"][-1]["observed"]["verified"], True)

    def test_packet_types_and_command_diagnostics_reach_the_executor(self):
        unknown = FILES.replace("'pubkey enc', 'encrypted data'", "'pubkey enc', 'private-test-content'")
        step = self.execute("gnupg-recipients", unknown)["steps"][-1]
        self.assertEqual(step["status"], "FAIL")
        self.assertEqual(step["observed"]["header"], {"packets": ["pubkey enc", "other"]})
        for label in ("aead encrypted", "ocb encrypted"):
            with self.subTest(label=label):
                aead = FILES.replace("'pubkey enc', 'encrypted data'", f"'pubkey enc', '{label}'")
                self.assertEqual(self.execute("gnupg-recipients", aead)["status"], "PASS")
                self.assertEqual(actions.packet_types({"header": {"packets": [label]}}), [label])
        failed = FILES.replace("print('Recipients added.')", "reject('Only public-key-only GnuPG messages support --add.')")
        step = self.execute("gnupg-add", failed)["steps"][-1]
        self.assertEqual((step["status"], step["observed"]["exit"]), ("FAIL", 1))
        self.assertEqual(step["observed"]["diagnostics"], {"text-0": False, "gnupg-packet-policy": True})

    def test_signatures_reject_a_different_signer_and_changed_input(self):
        for method in ("openssl", "gnupg"):
            with self.subTest(method=method):
                self.assertEqual(self.execute(method + "-signatures", FILES)["status"], "PASS")

    def test_verifying_with_the_wrong_signer_fails(self):
        broken = FILES.replace("if sig.read_bytes() != signer + data:", "if False:")
        result = self.execute("openssl-signatures", broken)
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "reject-signer"))

    def test_protected_key_uses_private_prompts(self):
        self.assertEqual(self.execute("openssl-key-pair", FILES)["status"], "PASS")

    def test_missing_cms_tool_blocks_only_its_recipe(self):
        self.assertEqual(self.execute("openssl-key-pair", FILES, provider=False)["status"], "BLOCKED")

    def test_failed_recipient_export_closes_agents_and_stops(self):
        with patch.object(PrivateKeyrings, "close", return_value={"clean": True}) as close:
            failure = self.execute("gnupg-recipients", FILES.replace("Recipient exported.", "Unexpected result."))
        close.assert_called_once()
        self.assertEqual((failure["status"], failure["steps"][-1]["id"]), ("FAIL", "export-old"))

    def test_add_recipient_keeps_payload_and_both_can_read(self):
        self.assertEqual(self.execute("gnupg-add", FILES)["status"], "PASS")

    def test_add_recipient_cannot_replace_encrypted_payload(self):
        changed = FILES.replace("added + Path(args[-2]).read_bytes()", "added + Path(args[-2]).read_bytes() + b'!'")
        result = self.execute("gnupg-add", changed)
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "same-encrypted-payload"))

    def test_benchmark_reports_one_verified_age_workload(self):
        self.assertEqual(self.execute("age-benchmark", FILES)["status"], "PASS")

    def test_benchmark_rejects_inconsistent_rate(self):
        result = self.execute("age-benchmark", FILES.replace("MiB_per_second=4.0", "MiB_per_second=6.0"))
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "one-file-round-trip"))


if __name__ == "__main__":
    unittest.main()
