"""Verify the distinct F04 case keys and the closed-vault evidence contract."""

from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from lurker_lab.suites.planning.catalog import BITCOIN, key_for
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.freebsd.freebsd_backing_case import CHECKS, CRYFS_CHECKS, backing_checks
from lurker_lab.suites.freebsd.freebsd_backing_case import freebsd_cryfs_recipe, freebsd_pefs_recipe
from lurker_lab.suites.operations import execute_case, supported_operations


class FreeBSDPEFSCaseTests(unittest.TestCase):
    def test_console_uses_distinct_credential_recipes_and_the_frozen_pdf(self):
        catalog, rows = development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="freebsd-profile")
        credentials = ("keyfile", "passphrase")
        selected = [catalog["recipes"][row["recipe_sha256"]] for row in rows if row["id"] == "F04"]
        self.assertEqual(selected, [freebsd_pefs_recipe(credential) for credential in credentials])
        for recipe in selected:
            self.assertEqual(recipe["requires"], [key_for("freebsd", "B05")])
            case = SimpleNamespace(recipe=recipe)
            inputs, state, lock = object(), {}, {}
            identity = SimpleNamespace(host_id="freebsd")
            root = Path("/private/archive")
            with patch("lurker_lab.suites.operations.freebsd_backing_case") as run:
                execute_case(case, {"inputs": inputs, "state": state, "identity": identity, "lock": lock, "archive": root})
                run.assert_called_once_with(case, inputs, identity, state, root / "fixtures" / BITCOIN["sha256"], lock)
        cryfs = [catalog["recipes"][row["recipe_sha256"]] for row in rows if row["id"] == "F03"]
        self.assertEqual(cryfs, [freebsd_cryfs_recipe(filesystem) for filesystem in ("exfat", "ntfs")])
        self.assertTrue(all(recipe["requires"] == [key_for("freebsd", "B05")] for recipe in cryfs))

    def test_proof_requires_original_credential_and_all_three_payload_phases(self):
        original = {"paper.pdf": BITCOIN["sha256"], "page.txt": "3f97c94e42005383ef57dbe158e8c2b091866650ef367a92bf74ad20c6bdd98f"}
        final = original | {"page.txt": "866f0eba1e2b2a6c4b37bb496c706e156bce5402df6eafbaf3dc848f8e25cb2d",
                            "second.txt": "86439bc0761646c5ed65902279dd551d892c1f038a76974783fd66b814e0f677"}
        request = {"credential": "password", "product_commit": "1" * 40, "cli_sha256": "2" * 64}
        command_names = ["create", "mount", "unmount", "mount", "unmount", "mount", "unmount"]
        facts = {"os": "FreeBSD", "commit": request["product_commit"], "binary_sha256": request["cli_sha256"],
                 "backend": "pefs", "filesystem": "ufs2", "credential": "password", "status": "passed",
                 "sudo_cli": True, "mount_remaining": False, "input_sha256": original, "write_sha256": original,
                 "append_sha256": final, "verify_sha256": final, "initial_root_metadata": {"uid": 1001, "gid": 1001, "mode": "0o700"},
                 "pefs_metadata_preserved_after_close": ["write", "append", "verify"],
                 "commands": [{"action": name, "exit_code": 0, "timed_out": False, "prompts": count}
                              for name, count in zip(command_names, (2, 1, 0, 1, 0, 1, 0))]}
        observed = {"status": "observed", "exit": 0, "receipt_status": "passed", "backing_format": "ufs2",
                    "module_kernel": "1501000", "facts": facts}
        self.assertEqual(backing_checks(observed, request, 1001, 1001, "pefs"), dict.fromkeys(CHECKS, True))
        self.assertFalse(backing_checks(observed, request | {"credential": "keyfile"}, 1001, 1001, "pefs")[CHECKS[1]])
        for name, check in (("mount_remaining", CHECKS[1]), ("verify_sha256", CHECKS[2]),
                            ("pefs_metadata_preserved_after_close", CHECKS[3])):
            altered = deepcopy(observed)
            del altered["facts"][name]
            self.assertFalse(backing_checks(altered, request, 1001, 1001, "pefs")[check])
        cryfs_request = request | {"backing": "exfat", "cryfs_revision": "3" * 40}
        cryfs = observed | {"backing_format": "exfat", "patches": {}, "cryfs_revision": "3" * 40,
                            "facts": facts | {"filesystem": "exfat", "backend": "cryfs", "sudo_cli": False}}
        self.assertEqual(backing_checks(cryfs, cryfs_request, 1001, 1001, "cryfs"), dict.fromkeys(CRYFS_CHECKS, True))
        self.assertFalse(backing_checks(cryfs | {"patches": {"changed.patch": "digest"}},
                                        cryfs_request, 1001, 1001, "cryfs")[CRYFS_CHECKS[0]])
