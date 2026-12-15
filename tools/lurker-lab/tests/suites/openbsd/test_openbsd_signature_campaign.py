from hashlib import sha256
import unittest

from lurker_lab.suites.openbsd.openbsd_signature_campaign import EXITS, signature_recipe, verify_signature_result


class NativeSignatureTests(unittest.TestCase):
    def test_native_refusals_require_the_original_file_and_unchanged_package_inventory(self):
        package = {"path": "openbsd/example.tgz", "sha256": "a" * 64}
        commands = {name + ".exit": str(code) + "\n" for name, code in EXITS.items()}
        commands.update({"untrusted.stderr": "/etc/signify/lurker-qa-abc-pkg.pub",
                         "modified-signature.stderr": "signature mismatch",
                         "packages-before.stdout": "before", "packages-after.stdout": "before"})
        report = {"commands": commands, "status": "PASS", "package": "example.tgz", "signed_sha256": "b" * 64,
                  "input_sha256": package["sha256"], "exits": EXITS, "package_list_sha256": sha256(b"before").hexdigest()}
        self.assertEqual(verify_signature_result(report, package), (True, True))
        self.assertFalse(verify_signature_result(report | {"input_sha256": "c" * 64}, package)[0])
        commands["packages-after.stdout"] = "changed"
        self.assertEqual(verify_signature_result(report, package), (True, False))
        for name in ("untrusted.exit", "modified.exit", "modified-signature.exit", "modified-signature.stderr"):
            changed = report | {"commands": commands | {name: "0\n"}}
            self.assertFalse(verify_signature_result(changed, package)[0])
        self.assertEqual(signature_recipe()["requires"], [])

    def test_only_openbsd_package_dry_run_is_selected(self):
        from lurker_lab.suites.campaigns.campaign_catalog import campaign_catalog
        from lurker_lab.suites.worker import required_tools

        catalog, rows = campaign_catalog(["openbsd"], "signatures")
        row, = rows
        recipe = catalog["recipes"][row["recipe_sha256"]]
        self.assertEqual(recipe, signature_recipe())
        self.assertEqual(recipe["artifact_kind"], "package")
        self.assertEqual(required_tools(recipe), {"python"})
        with self.assertRaises(ValueError):
            campaign_catalog(["freebsd"], "signatures")
