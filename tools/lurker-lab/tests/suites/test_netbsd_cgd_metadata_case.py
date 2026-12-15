"""Verify the installed CGD metadata case and its cleanup."""

import base64
from datetime import timedelta
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.common.records import json_bytes
from lurker_lab.suites.cases import Case, CaseFailed
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_case import netbsd_cgd_metadata_case
from lurker_lab.suites.netbsd.netbsd_cgd_metadata_recipe import netbsd_cgd_metadata_recipe
from lurker_lab.suites.netbsd.netbsd_cgd_parameters import cgd_parameters
from lurker_lab.suites.operations import supported_operations
from lurker_lab.suites.planning.qualification_scope import metadata_scope_keys


class NetBSDCgdMetadataCaseTests(unittest.TestCase):
    def test_console_selection_admits_the_required_metadata_case(self):
        catalog, rows = development_catalog(["netbsd"], "a" * 64, supported_operations("netbsd"), suite="netbsd")
        row, = (row for row in rows if row["id"] == "V09")
        self.assertIn(row["key"], metadata_scope_keys("netbsd"))
        self.assertEqual(row["requires"], [next(item["key"] for item in rows if item["id"] == "B05")])
        self.assertEqual(catalog["recipes"][row["recipe_sha256"]], netbsd_cgd_metadata_recipe())

    def test_sidecar_must_match_and_only_the_closed_fixture_is_retired(self):
        for memory in (262144, 65536):
            with self.subTest(memory=memory), tempfile.TemporaryDirectory() as directory:
                self.exercise_metadata_case(Path(directory), memory)

    def exercise_metadata_case(self, root, memory):
        salt = base64.b64encode(b"\0\0\0\x80" + bytes(range(16)))
        data = (b"algorithm aes-xts;\niv-method encblkno1;\nkeylength 512;\nverify_method ffs;\nkeygen argon2id {\n"
                b" iterations 3;\n memory 262144;\n parallelism 2;\n version 19;\n salt " + salt + b";\n};\n")
        observed = cgd_parameters(data) | {"memory_kib": memory}
        recipe = netbsd_cgd_metadata_recipe()
        row = {"key": recipe["key"], "recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest(),
               "assertions": [check["id"] for check in recipe["assertions"]]}
        case = Case({"deadline": utc_text(utc_now() + timedelta(seconds=600))}, row, recipe, "a" * 64,
                    root / "result", root / "work")
        identity = SimpleNamespace(uid=os.getuid())
        inputs = object()
        package = object()
        owner = object()
        claim = {"image": "/private/source/image", "source_parent": "/private/source",
                 "mountpoint": "/private/mnt", "source": None, "source_parent_identity": {}}
        source = {"device": 1, "inode": 2, "uid": identity.uid, "gid": os.getgid(), "mode": 0o100600,
                  "bytes": 536870912, "links": 1}
        sidecar = {"device": 1, "inode": 3, "uid": identity.uid, "gid": os.getgid(), "mode": 0o100600,
                   "size": len(data), "profile": observed}
        bound = {"claim": claim | {"source": source, "profile": {"sidecar": sidecar}},
                 "state": {"status": "closed", "next_phase": 0,
                           "release": {"kernel_vnodes": 0, "kernel_cgd": 0, "process_references": 0}}}
        fixture = SimpleNamespace(call=Mock(side_effect=[{"claim": claim}, bound]))
        before = {"valid": True}

        def command(action, image, mountpoint, password):
            self.assertEqual((action, image, mountpoint), ("create", claim["image"], claim["mountpoint"]))
            self.assertIsInstance(password, bytes)
            for suffix in ("installed-source-match", "completed", "private-protocol-valid"):
                case.check("create-" + suffix, True)
            case.check("create-exit", 0)

        def frontend(*args, **kwargs):
            case.check("installed-artifact-match", True)
            return SimpleNamespace(command=command)

        module = "lurker_lab.suites.netbsd.netbsd_cgd_metadata_case."
        with (patch(module + "private_environment", return_value={}),
              patch(module + "NetBSDStorageFixture", return_value=fixture),
              patch(module + "CliStorageFrontend", side_effect=frontend),
              patch(module + "capture_storage", return_value=({}, before)),
              patch(module + "storage_leaf_matches", return_value=True),
              patch(module + "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}),
              patch(module + "cleanup_storage_smoke", return_value={"inventory_restored": True, "clean": True}) as cleanup):
            if memory == 262144:
                netbsd_cgd_metadata_case(case, inputs, identity, package, owner)
                self.assertEqual(case.status, "PASS")
                self.assertEqual([step["id"] for step in case.steps], row["assertions"])
            else:
                with self.assertRaisesRegex(CaseFailed, "cgd-memory-kib"):
                    netbsd_cgd_metadata_case(case, inputs, identity, package, owner)
            cleanup.assert_called_once_with(case, inputs, identity, {}, None, fixture, before)
            self.assertEqual([call.args for call in fixture.call.call_args_list], [("prepare",), ("bind-source",)])
