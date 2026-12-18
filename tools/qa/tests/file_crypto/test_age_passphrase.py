from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.records import sha256_file
from lurker_lab.common.source import package_tools
from lurker_lab.suites.file_crypto.age_passphrase import age_passphrase
import test_workspace as fixtures


CLI = r'''import hashlib,hmac,os,pathlib,sys,termios
tty=open('/dev/tty','r+b',buffering=0)
flags=termios.tcgetattr(tty);flags[3]&=~(termios.ECHO|termios.ECHONL)
termios.tcsetattr(tty,termios.TCSANOW,flags)
tty.write(b'New passphrase: ' if sys.argv[1]=='encrypt' else b'Passphrase: ');credential=tty.readline().strip();tty.write(b'\n')
source,destination=map(pathlib.Path,sys.argv[-2:])
if sys.argv[1]=='encrypt':
 tty.write(b'Confirm new passphrase: ');confirmation=tty.readline().strip();tty.write(b'\n')
 if credential!=confirmation:raise SystemExit(4)
 payload=source.read_bytes()[::-1]
 data=b'fixture-only:'+hmac.digest(credential,payload,'sha256')+payload
else:
 data=source.read_bytes();payload=data[45:]
 if not hmac.compare_digest(data[13:45],hmac.digest(credential,payload,'sha256')):
  print('Decrypting age file: native protocol fixture authentication failed')
  # WRONG_OUTPUT
  raise SystemExit(7)
 data=payload[::-1]
descriptor=os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
with os.fdopen(descriptor,'wb') as output:output.write(data)
# OUTPUT_MODE
'''
RIGHT, WRONG = "Native-Right-Fixture-Credential-354619", "Native-Wrong-Fixture-Credential-240718"


class NativeAgeCaseTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.binary = self.fixture.executable("lurker", CLI)
        self.payload = self.fixture.root / "public-fixture.pdf"
        self.payload.write_bytes(b"Public protocol fixture bytes.\n" * 20)
        self.expected = {"name": "protocol.pdf", "url": "https://invalid.example/protocol.pdf", "bytes": self.payload.stat().st_size,
                         "sha256": sha256_file(self.payload)}
        archive = self.fixture.root / "tools.zip"
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools=self.fixture.inputs.tools | {"python": sys.executable},
                              tools_archive=archive, tools_sha256=packaged["sha256"])

    def installed(self, case, state):
        case.artifact_sha256 = "3" * 64
        case.add_evidence("installed-protocol-fixture", {"kind": "native-tool-control"})
        case.check("installed-artifact-match", True)
        return str(self.binary)

    def execute(self, host="debian"):
        def configure(recipe):
            recipe["parameters"]["input"] = self.expected
        case = self.fixture.case("E01", configure, host=host)
        with patch("lurker_lab.suites.file_crypto.age_passphrase.installed_candidate", side_effect=self.installed), \
             patch("lurker_lab.suites.file_crypto.age_passphrase.secrets.token_urlsafe", side_effect=[RIGHT, WRONG]) as credentials, \
             patch.object(case, "private_terminal_operation", wraps=case.private_terminal_operation) as terminal:
            system = "Darwin" if host == "macos" else "Linux"
            result = case.run(lambda item: age_passphrase(item, self.inputs, SimpleNamespace(host_id=host, system=system), {}, self.payload))
            if host == "macos":
                self.assertEqual(credentials.call_count, 2)
                self.assertEqual([call.args[0] for call in terminal.call_args_list],
                                 ["age-encrypt", "age-decrypt", "age-wrong-decrypt"])
        for root in (case.work, case.result_root):
            for path in root.rglob("*"):
                if path.is_file():
                    data = path.read_bytes()
                    self.assertNotIn(RIGHT.encode(), data, str(path))
                    self.assertNotIn(WRONG.encode(), data, str(path))
                    self.assertNotIn(RIGHT.encode().hex().encode(), data, str(path))
                    self.assertNotIn(WRONG.encode().hex().encode(), data, str(path))
        self.assertFalse(list((case.work / "payload").iterdir()))
        return result

    def test_hidden_credentials_byte_comparison_rejection_and_cleanup_are_all_required(self):
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertEqual(result["steps"][-1]["id"], "cleanup-complete")
        self.assertEqual(self.payload.read_bytes(), b"Public protocol fixture bytes.\n" * 20)

    def test_encoded_terminal_credentials_are_withheld_before_any_output_is_persisted(self):
        self.binary.write_text(self.binary.read_text().replace('# OUTPUT_MODE', 'print(credential.hex())'))
        result = self.execute()
        self.assertEqual((result['status'], result['cleanup']), ('PASS', 'clean'))

    def test_mac_requires_wrong_passphrase_refusal_and_private_cleanup(self):
        result = self.execute(host="macos")
        self.assertEqual((result["status"], result["cleanup"]), ("PASS", "clean"))
        self.assertIn("wrong-private-staging-absent", [step["id"] for step in result["steps"]])

    def test_mac_rejects_a_wrong_passphrase_success(self):
        self.binary.write_text(self.binary.read_text().replace("SystemExit(7)", "SystemExit(0)"))
        result = self.execute(host="macos")
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "wrong-decrypt-exit"))

    def test_wrong_credential_cannot_leave_partial_plaintext_and_still_pass(self):
        self.binary.write_text(self.binary.read_text().replace("# WRONG_OUTPUT", "destination.write_bytes(b'partial plaintext')"))
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "clean"))
        self.assertEqual(result["steps"][-1]["id"], "wrong-output-absent")

    def test_world_readable_restored_plaintext_is_a_failure_with_verified_cleanup(self):
        self.binary.write_text(self.binary.read_text().replace("# OUTPUT_MODE", "if sys.argv[1]=='decrypt':destination.chmod(0o644)"))
        result = self.execute()
        self.assertEqual((result["status"], result["cleanup"]), ("FAIL", "clean"))
        self.assertEqual(result["steps"][-1]["id"], "restored-private")
