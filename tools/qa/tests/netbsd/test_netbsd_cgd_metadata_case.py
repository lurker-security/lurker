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
from lurker_lab.suites.resources import CaseResources
from lurker_lab.common.commands import utc_now, utc_text
from lurker_lab.suites.interfaces.terminal_protocol import terminal_diagnostics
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
        for failure in (None, "cgd-memory-kib", "cgd-metadata-dump", "cgd-metadata-backup", "cgd-private-backup",
                        "cgd-backup-check"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as directory:
                self.exercise_metadata_case(Path(directory), failure)

    def exercise_metadata_case(self, root, failure):
        salt = base64.b64encode(b"\0\0\0\x80" + bytes(range(16)))
        data = (b"algorithm aes-xts;\niv-method encblkno1;\nkeylength 512;\nverify_method ffs;\nkeygen argon2id {\n"
                b" iterations 3;\n memory 262144;\n parallelism 2;\n version 19;\n salt " + salt + b";\n};\n")
        observed = cgd_parameters(data)
        if failure == "cgd-memory-kib":
            observed["memory_kib"] = 65536
        recipe = netbsd_cgd_metadata_recipe()
        row = {"host": "netbsd", "key": recipe["key"], "recipe_sha256": hashlib.sha256(json_bytes(recipe)).hexdigest(),
               "assertions": [check["id"] for check in recipe["assertions"]]}
        case = Case({"round": "control", "deadline": utc_text(utc_now() + timedelta(seconds=600))}, row, recipe, "a" * 64,
                    root / "result", root / "work")
        identity = SimpleNamespace(uid=os.getuid(), system="NetBSD")
        inputs = SimpleNamespace(environment={})
        case.resources = CaseResources(case, {"inputs": inputs})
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
            return SimpleNamespace(command=command, binary="/usr/pkg/bin/lurker")

        backup = case.work / "tmp" / "cgd-recovery.json"

        def private_command(label, argv, cwd, environment, native, timeout_seconds):
            self.assertEqual((cwd, native), (case.work, inputs))
            self.assertEqual(argv[0], "/usr/pkg/bin/lurker")
            self.assertEqual(argv[2:5], ["--method", "cgd", "--color=never"])
            self.assertEqual(argv[-1], claim["image"])
            if argv[1] == "metadataDump":
                self.assertEqual(argv[5:-1], ["--json"])
                output = (b'{"algorithm":"aes-xts","bytes":207,"iv-method":"encblkno1","keygen":"argon2id",'
                          b'"keylength":"512","method":"cgd","verified":false,"verify_method":"ffs"}\n')
                if failure == label:
                    output = output.replace(b'512', b'256')
            elif argv[1] == "metadataBackup":
                self.assertEqual(argv[5:-1], ["--output", str(backup)])
                backup.write_bytes(b"private test data")
                backup.chmod(0o644 if failure == "cgd-private-backup" else 0o600)
                output = b"Saved private recovery metadata.\r\n"
            else:
                self.assertEqual(argv[1], "check")
                self.assertEqual(argv[5:-1], ["--backup", str(backup)])
                self.assertTrue(backup.is_file())
                output = b"Current metadata: identical. Credentials unverified.\r\n"
                if failure == label:
                    output = output.replace(b"identical", b"different")
            diagnostics = terminal_diagnostics(output, recipe["parameters"]["private_diagnostics"][label])
            return {"status": "completed", "exit": int(failure == label == "cgd-metadata-backup"), "protocol_valid": True,
                    "published_log": None, "duration_ms": 5, "diagnostics": diagnostics}

        module = "lurker_lab.suites.netbsd.netbsd_cgd_metadata_case."
        with (patch.object(case.resources, "run_storage", side_effect=lambda fixture, frontend, actions: actions(case)),
              patch.object(case, "private_operation", side_effect=private_command),
              patch(module + "NetBSDStorageFixture", return_value=fixture),
              patch(module + "CliStorageFrontend", side_effect=frontend),
              patch(module + "capture_storage", return_value=({}, before)),
              patch(module + "storage_leaf_matches", return_value=True),
              patch(module + "installed_package_unchanged", return_value={"bytes_match": True, "admin_owned": True}),
              patch("lurker_lab.suites.storage.storage_smoke_cleanup.cleanup_storage_smoke", return_value={"inventory_restored": True, "clean": True}) as cleanup):
            if failure is None:
                netbsd_cgd_metadata_case(case, inputs, identity, package, owner)
                self.assertEqual(case.status, "PASS")
                self.assertEqual([step["id"] for step in case.steps], row["assertions"])
            else:
                with self.assertRaisesRegex(CaseFailed, failure):
                    netbsd_cgd_metadata_case(case, inputs, identity, package, owner)
            if failure in (None, "cgd-metadata-backup", "cgd-private-backup", "cgd-backup-check"):
                self.assertTrue(backup.exists())
            case.resources.finish(complete=failure is None)
            self.assertFalse(backup.parent.exists())
            self.assertFalse(case.retained)
            self.assertNotIn(b"private test data", json_bytes(case.steps))
            environment = dict(HOME=str(case.work/"home"), TMPDIR=str(backup.parent))
            cleanup.assert_called_once_with(case, inputs, identity, environment, SimpleNamespace(command=command, binary="/usr/pkg/bin/lurker"), fixture, before)
            self.assertEqual([call.args for call in fixture.call.call_args_list], [("prepare",), ("bind-source",)])
