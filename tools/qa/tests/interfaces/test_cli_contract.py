from hashlib import sha256
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.common.inventory import HOST_IDS
from lurker_lab.common.records import json_bytes
from lurker_lab.common.source import package_tools
from lurker_lab.suites.cases import Case
from lurker_lab.suites.executor import execute_child
from lurker_lab.suites.interfaces import cli_contract as contract
from lurker_lab.suites.planning.catalog import CLI_ACTIONS, key_for
from lurker_lab.suites.schema import case_key, plan_row


CREATE_HELP = """lurker create [OPTIONS] SOURCE
Initialize encrypted storage

Methods
  luks1 luks2 veracrypt apple geli cgd softraid gocryptfs cryfs cryptomator pefs

Options
  --method METHOD
  --mode privileged|unprivileged (LUKS or VeraCrypt file vault)
  --size SIZE (512MiB, 4GiB)
  --filesystem FILESYSTEM
  --cipher aes|serpent|twofish
  --key-file KEY_FILE
  --force
  --color auto|always|never"""
INDEX = "\n".join(f"  {name:<21} Purpose" for name in CLI_ACTIONS)
CREATE_OPTIONS = ("create", "--color=never", "--method=luks2", "--mode=privileged", "--size=512MiB",
                  "--filesystem=btrfs", "--cipher=aes", "--key-file=sample", "--force",
                  "--", "-one", "two", "three")
INVALID_CREATE = (1, "lurker: Invalid arguments for create. Run lurker create --help.")
UNKNOWN = (1, "lurker: Invalid option --qa-invalid. Run lurker help.")
CREATE = {
    ("help",): (0, INDEX),
    ("--version",): (0, "lurker 1.2.3"),
    ("create", "--help"): (0, CREATE_HELP),
    CREATE_OPTIONS: INVALID_CREATE,
    ("create",): INVALID_CREATE,
    ("create", "--qa-invalid"): UNKNOWN,
    ("create", "--size", "1GiB", "."): (1, "lurker: Choose a regular file or native device. "
                                        "Directory creation requires a directory method."),
}
GENERATE = {
    ("help", "generatePassphrase"): (0, "lurker generatePassphrase [OPTIONS]\nGenerate a random password\n\n"
                                     "Methods\n  luks1 luks2 veracrypt apple geli cgd softraid gocryptfs "
                                     "cryfs cryptomator pefs age gnupg openssl\n\nOptions\n"
                                     "  --length N (1–4096 characters, default 43)\n  --uppercase\n  --lowercase\n"
                                     "  --numbers\n  --special-characters\n  --space\n  --color auto|always|never"),
    ("generatePassphrase", "--color=never", "--length=16", "--uppercase", "--lowercase", "--numbers",
     "--special-characters", "--space", "--", "-one", "two", "three"):
        (1, "lurker: Invalid arguments for generatePassphrase. Run lurker generatePassphrase --help."),
    ("generatePassphrase", "--qa-invalid"): UNKNOWN,
    ("generatePassphrase", "--color=bad"): (1, "lurker: Choose --color auto, always or never."),
    ("generatePassphrase", "--length=0"): (1, "lurker: Choose a length from 1 to 4096 characters."),
    ("generatePassphrase", "--length=4097"): (1, "lurker: Choose a length from 1 to 4096 characters."),
    ("generatePassphrase", "--space"): (1, "lurker: Select another character set with spaces."),
    ("generatePassphrase", "--length=1", "--lowercase", "--numbers"):
        (1, "lurker: Allow at least one character per selected set."),
}


def row(recipe):
    fields = {field: recipe[field] for field in ("key", "id", "host", "suite", "requires")}
    return plan_row(fields | {"recipe_sha256": sha256(json_bytes(recipe)).hexdigest(),
                              "assertions": [check["id"] for check in recipe["assertions"]]})


class CliContractTests(unittest.TestCase):
    def execute(self, responses, name="create", *, write_file=False):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        binary = root / "synthetic-cli"
        binary.write_text(f"""#!{sys.executable}
import pathlib, sys
if {write_file}:
    pathlib.Path("unexpected").touch()
code, text = {responses!r}[tuple(sys.argv[1:])]
print(text)
sys.exit(code)
""")
        binary.chmod(0o700)
        identity = SimpleNamespace(host_id="debian", system="Linux")
        inputs = SimpleNamespace(environment={"PATH": "/usr/bin:/bin"}, tools={"python": sys.executable})
        if name == "generatePassphrase":
            inputs.tools_archive = root / "tools.zip"
            inputs.tools_sha256 = package_tools(inputs.tools_archive)["sha256"]
        recipe = contract._recipe("debian", name)
        plan = {"round": "synthetic", "deadline": "2099-01-01T00:00:00Z"}
        case = Case(plan, row(recipe), recipe, "1" * 64, root / "results", root / "work", "2" * 64)

        def installed(current, state):
            current.check("installed-artifact-match", True)
            return str(binary)

        with patch.object(contract, "installed_candidate", side_effect=installed):
            result = case.run(lambda value: execute_child(value, lambda child: contract.cli_contract(child, inputs, identity, {})))
        self.assertEqual(result["cleanup"], "clean")
        for path in ("payload", "home", "tmp"):
            self.assertFalse((case.work / path).exists())
        return result, case

    def test_each_host_has_one_installed_cli_case_per_action(self):
        self.assertEqual(len(contract.COMMANDS), 25)
        self.assertEqual(set(contract.RULES), set(CLI_ACTIONS))
        for host in HOST_IDS:
            recipes = contract.cli_contract_recipes(host)
            self.assertEqual([recipe["parameters"]["action"] for recipe in recipes], CLI_ACTIONS)
            self.assertEqual(len({recipe["key"] for recipe in recipes}), 25)
            for recipe in recipes:
                self.assertEqual(case_key(row(recipe)["key"])[6:8], ["login-user", "cli"])
                self.assertEqual(recipe["requires"], [key_for(host, "B05")])
                self.assertEqual((recipe["phase"], recipe["artifact_kind"]), ("exercise", "installed"))
                name = recipe["parameters"]["action"]
                _, args, _ = next(contract._probes(name, contract.native_system(host)))
                self.assertEqual(args[-4:], ["--", "-one", "two", "three"])
                options = {"--" + key for key in contract.COMMANDS[name][1].split()}
                self.assertEqual({arg.partition("=")[0] for arg in args[2:-4]}, options)

    def test_linux_probes_do_not_request_luks1(self):
        for name in CLI_ACTIONS:
            for _, args, _ in contract._probes(name, "Linux"):
                self.assertNotIn("luks1", " ".join(args))

    def test_create_records_the_complete_plan_and_logs(self):
        result, case = self.execute(CREATE)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual([step["id"] for step in result["steps"]], case.planned["assertions"])
        logs = [step["log"] for step in result["steps"] if step["log"]]
        self.assertEqual(len(logs), len(CREATE))
        self.assertTrue(all((case.result_root / log).is_file() for log in logs))

    def test_aliases_use_the_same_help_and_all_argument_checks(self):
        for name, alias in (("open", "mount"), ("close", "unmount")):
            checks = {item["id"]: item["expected"] for item in contract._recipe("debian", name)["assertions"]}
            self.assertEqual(checks["alias-help"], checks["subcommand-help"])
            probes = {label: (args, error) for label, args, error in contract._probes(name, "Linux")}
            for label, (args, error) in probes.items():
                if args[0] == name:
                    self.assertEqual(probes["alias-" + label], ([alias, *args[1:]], error))

    def test_missing_method_reaches_the_required_option_check(self):
        for name in ("encrypt", "generateKeyPair", "recipientExport", "recipientSet", "signatureCreate", "signatureVerify"):
            probe, = [(args, error) for label, args, error in contract._probes(name, "Linux")
                      if label == "missing-method"]
            self.assertEqual(probe[1], name + " requires --method.")
            self.assertEqual(len(probe[0]), 1 if name in ("generateKeyPair", "recipientExport") else 3)

    def test_missing_extra_and_duplicate_actions_fail(self):
        for index in (INDEX.split("\n", 1)[1], INDEX + "\n  other  Added", INDEX + "\n  create  Duplicate"):
            result, _ = self.execute(CREATE | {("help",): (0, index)})
            self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "help-actions"))

    def test_help_detects_method_operand_option_and_value_changes(self):
        for old, new in (("luks2 ", ""), ("SOURCE", "FILE"), ("--force", "--force VALUE"),
                         ("--size SIZE", "--size"), ("privileged|unprivileged", "privileged")):
            self.assertNotEqual(contract._read_help(CREATE_HELP.replace(old, new)), contract._expected_help("create"))
        self.assertNotEqual(contract._read_help(CREATE_HELP + "\n  --force"), contract._expected_help("create"))

    def test_shredder_help_requires_a_warning_and_confirmation(self):
        help_text = "lurker shred FILE\nDelete one file.\nThis cannot be undone.\nType the action name to confirm."
        self.assertEqual(contract._read_help(help_text), contract._expected_help("shred"))
        self.assertNotEqual(contract._read_help(help_text.splitlines()[0]), contract._expected_help("shred"))

    def test_crash_wrong_exit_or_rejected_option_cannot_pass(self):
        for wrong in ((101, INVALID_CREATE[1]), (0, INVALID_CREATE[1]), (1, "lurker: Invalid option --mode.")):
            result, _ = self.execute(CREATE | {CREATE_OPTIONS: wrong})
            self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "option-syntax"))
            check = result["steps"][-1]
            self.assertEqual(check["expected"]["exit"], 1)
            self.assertEqual(check["observed"], {"status": "completed", "exit": wrong[0], "output": wrong[1].rstrip()})

    def test_unexpected_file_creation_fails_and_cleans_up(self):
        result, _ = self.execute(CREATE, write_file=True)
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "no-files-written"))
        self.assertEqual(sum(result["steps"][-1]["observed"].values()), 1)

    def test_passphrase_commands_withhold_unexpected_output(self):
        result, _ = self.execute(GENERATE, "generatePassphrase")
        self.assertEqual(result["status"], "PASS")
        bad = GENERATE | {("generatePassphrase", "--qa-invalid"): (1, UNKNOWN[1] + "\nprivate-canary")}
        result, case = self.execute(bad, "generatePassphrase")
        self.assertEqual((result["status"], result["steps"][-1]["id"]), ("FAIL", "unknown-option"))
        for root in (case.result_root, case.work):
            for path in root.rglob("*"):
                if path.is_file():
                    self.assertNotIn(b"private-canary", path.read_bytes())

    def test_changed_recipe_is_refused_before_installation_lookup(self):
        recipe = contract._recipe("debian", "shred")
        recipe["parameters"]["action"] = "scramble"
        with self.assertRaises(ValueError):
            contract.cli_contract(SimpleNamespace(recipe=recipe), None, SimpleNamespace(host_id="debian", system="Linux"), {})


if __name__ == "__main__":
    unittest.main()
