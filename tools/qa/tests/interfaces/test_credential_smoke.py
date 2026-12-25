from dataclasses import replace
import os
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.source import package_tools
from lurker_lab.suites.interfaces.credential_recipe import credential_smoke_recipe
from lurker_lab.suites.interfaces.credential_smoke import credential_smoke, keyfile_snapshot
import test_workspace as fixtures


CLI = '''import base64,os,pathlib,sys
if sys.argv[1]=='generatePassphrase':
 if sys.argv[2:]==['--length=1','--numbers']: print('8');raise SystemExit(0)
 if sys.argv[2:]==['--length','4096']: print('Z_'*2048);raise SystemExit(0)
 if sys.argv[2:]==['--length','16','--uppercase','--lowercase','--numbers','--special-characters','--space']:
  print('Aa0! '*3+' ');raise SystemExit(0)
 print(base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=').decode());raise SystemExit(0)
path=pathlib.Path(sys.argv[2])
if path.exists():
 # REPEAT
 print('lurker: Key file destination already exists.',file=sys.stderr)
 raise SystemExit(1)
fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
os.write(fd,bytes(range(32)));os.close(fd)
# CREATED
'''


class CredentialSmokeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.WorkspaceAdapterTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        archive = self.fixture.root / "tools.zip"
        packaged = package_tools(archive)
        self.inputs = replace(self.fixture.inputs, tools={"python": sys.executable}, tools_archive=archive,
                              tools_sha256=packaged["sha256"])
        self.binary = self.fixture.executable("credential-cli", CLI)

    def execute(self, host="debian"):
        def configure(recipe):
            recipe.clear()
            recipe.update(credential_smoke_recipe(host))
        case = self.fixture.case("S01", configure, host=host)
        def installed(current, state):
            current.artifact_sha256 = "3" * 64
            current.check("installed-artifact-match", True)
            return str(self.binary)
        identity = SimpleNamespace(host_id=host, system="Darwin" if host == "macos" else "Linux")
        with patch("lurker_lab.suites.interfaces.credential_smoke.installed_candidate", side_effect=installed), \
             patch("lurker_lab.suites.interfaces.credential_smoke.installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}):
            result = case.run(lambda current: credential_smoke(current, self.inputs, identity, {}))
        self.assertEqual(result["cleanup"], "clean")
        self.assertFalse((case.work / "payload").exists())
        for root in (case.work, case.result_root):
            for path in root.rglob("*"):
                if path.is_file():
                    self.assertNotIn(bytes(range(32)), path.read_bytes())
                    self.assertNotIn(b"Aa0! " * 3, path.read_bytes())
                    self.assertNotIn(b"Z_" * 2048, path.read_bytes())
                    self.assertNotIn(b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", path.read_bytes())
        return result, case

    def test_native_script_checks_all_credential_assertions_and_removes_private_files(self):
        result, _ = self.execute()
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(result["steps"]), 22)

    def test_bad_passphrase_format_is_a_failed_assertion_with_clean_private_files(self):
        self.binary.write_text(self.binary.read_text().replace("print(base64.urlsafe_b64encode(bytes(range(32))).rstrip(b'=').decode())", "print('invalid')"))
        result, _ = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "passphrase-format"))

    def test_unrelated_failure_is_not_a_keyfile_refusal(self):
        self.binary.write_text(self.binary.read_text().replace("Key file destination already exists.", "Other error."))
        result, _ = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "keyfile-repeat-diagnostic"))

    def test_nonzero_repeat_that_damages_the_keyfile_cannot_pass(self):
        self.binary.write_text(self.binary.read_text().replace("# REPEAT", "path.write_bytes(b'x'*32)"))
        result, _ = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "keyfile-original-preserved"))

    def test_same_bytes_in_a_replacement_file_fail_preservation(self):
        self.binary.write_text(self.binary.read_text().replace(
            "# REPEAT", "other=path.with_suffix('.new');other.write_bytes(path.read_bytes());"
            "other.chmod(0o600);other.replace(path)"))
        result, _ = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "keyfile-original-preserved"))

    def test_public_keyfile_permissions_fail_before_passphrase_generation(self):
        self.binary.write_text(self.binary.read_text().replace("# CREATED", "path.chmod(0o644)"))
        result, case = self.execute()
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "keyfile-private-32-bytes"))
        self.assertFalse((case.work / "passphrase").exists())

    def test_mac_checks_refusal_and_preserves_the_original_keyfile(self):
        result, case = self.execute("macos")
        self.assertEqual(result["status"], "PASS")
        self.assertTrue((case.work / "keyfile-repeat").is_dir())
        self.assertEqual([step["id"] for step in result["steps"][-6:-2]],
                         ["keyfile-repeat-terminal-protocol", "keyfile-repeat-exit",
                          "keyfile-repeat-diagnostic", "keyfile-original-preserved"])

    def test_mac_rejects_a_successful_second_creation_even_if_bytes_match(self):
        self.binary.write_text(self.binary.read_text().replace("# REPEAT", "raise SystemExit(0)"))
        result, _ = self.execute("macos")
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "keyfile-repeat-exit"))

    def test_native_keyfile_observer_rejects_a_link_without_reading_it(self):
        path = self.fixture.root / "private.key"
        path.write_bytes(bytes(range(32)))
        path.chmod(0o600)
        self.assertIsNotNone(keyfile_snapshot(path))
        link = path.with_name("link")
        link.symlink_to(path)
        self.assertIsNone(keyfile_snapshot(link))
        link.unlink()
        os.link(path, link)
        self.assertIsNone(keyfile_snapshot(path))

    def test_every_installed_cli_recipe_checks_the_existing_keyfile(self):
        for host in HOST_IDS:
            recipe = credential_smoke_recipe(host)
            self.assertEqual(recipe["key"].split("/")[7], "cli")
            self.assertEqual(recipe["requires"][0].split("/")[1], "B05")
            self.assertTrue(recipe["key"].endswith("/default"))
            self.assertEqual(len(recipe["assertions"]), 22)


if __name__ == "__main__":
    unittest.main()
