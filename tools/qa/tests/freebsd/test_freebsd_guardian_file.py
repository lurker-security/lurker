"""Verify FreeBSD file and partition selection and installed close evidence."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from lurker_lab.suites.planning.catalog import BITCOIN
from lurker_lab.suites.planning.development_catalog import development_catalog
from lurker_lab.suites.freebsd.freebsd_backing_case import PAGE, PAGE_APPEND, SECOND_FILE
from lurker_lab.suites.freebsd.freebsd_guardian_file import freebsd_guardian_file_case, freebsd_guardian_file_recipe
from lurker_lab.suites.freebsd.freebsd_guardian_file import guardian_case_key, guardian_file_checks, partition_fixture
from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import administrator_guardian_file_source, choose_partition, guardian_file_request
from lurker_lab.suites.freebsd.freebsd_guardian_storage import (GELI_PARTITION_OPERATION, VERACRYPT_PARTITION_OPERATION,
                                                       FreeBSDVaultStorage, freebsd_guardian_storage_case, freebsd_guardian_storage_recipe,
                                                       freebsd_partition_storage_binding)
from lurker_lab.suites.freebsd.freebsd_ufs2_identity import freebsd_ufs2_identity
from lurker_lab.suites.operations import execute_case, supported_operations
from lurker_lab.suites.planning.qualification_requirements import other_qualification_gaps
from lurker_lab.suites.planning.qualification_scope import storage_scope_keys
from lurker_lab.suites.worker import required_capabilities, required_tools
from lurker_lab.suites.storage.veracrypt_listing import PROFILE_FIELDS, expected_veracrypt_profile
from freebsd.test_freebsd_geli_identity import LISTING as GELI_LISTING
from freebsd.test_freebsd_ufs2_identity import LISTING as UFS_LISTING


class FreeBSDGuardianFileTests(unittest.TestCase):
    def test_file_and_explicit_assignment_never_allocate_a_private_disk(self):
        case = Mock()
        for request in ({}, {"assignments": [{"kind": "guest-disk", "partition_uuid": "missing"}]}):
            original = deepcopy(request)
            with partition_fixture(case, None, None, None, request, []):
                self.assertEqual(request, original)
        case.operation.assert_not_called()
        case.cleanup_operation.assert_not_called()

    def test_private_disk_must_outlive_the_vault_and_restore_the_prior_inventory(self):
        recipe = freebsd_guardian_file_recipe("geli", "xfs", "device")
        assignment = {"kind": "virtual-disk", "serial": "fresh"}
        for vault, restored in (("clean", True), ("clean", False), ("retained", False)):
            with self.subTest(vault=vault, restored=restored), tempfile.TemporaryDirectory() as work:
                request = {"assignments": [], "transaction": "a" * 32}
                case = Mock(recipe=recipe, work=Path(work), cleanup="not-needed", retained=[])
                prepare, retire = (Path(work) / name for name in ("prepare", "retire"))
                prepare.write_text(json.dumps({"status": "attached", "assignment": assignment}))
                retire.write_text(json.dumps({"status": "removed"}))
                case.operation.return_value = {"status": "completed", "exit": 0, "log": prepare}
                case.cleanup_operation.return_value = {"status": "completed", "exit": 0, "log": retire}
                with patch("lurker_lab.suites.freebsd.freebsd_guardian_file.capture_storage",
                           side_effect=[(None, {"valid": True}), (None, {"valid": restored})]):
                    with partition_fixture(case, None, None, {}, request, []):
                        self.assertEqual(request["assignments"], [assignment])
                        case.cleanup_operation.assert_not_called()
                        case.cleanup = vault
                self.assertEqual(case.cleanup, "clean" if restored else "retained")
                self.assertEqual(bool(case.retained), not restored)
                self.assertEqual(case.cleanup_operation.call_count, int(vault == "clean"))
                if vault == "clean":
                    self.assertEqual(json.loads(case.cleanup_operation.call_args.kwargs["control_input"]),
                                     {"action": "retire-disk", "transaction": request["transaction"]})

    def test_unavailable_cam_sim_blocks_only_the_unassigned_device(self):
        recipe = freebsd_guardian_file_recipe("geli", "xfs", "device")
        with tempfile.TemporaryDirectory() as work:
            case = Mock(recipe=recipe, work=Path(work), retained=[])
            case.block.side_effect = RuntimeError("blocked")
            log = Path(work) / "probe"
            log.write_text(json.dumps({"status": "blocked", "problem": "existing LUN"}))
            case.operation.return_value = {"status": "completed", "exit": 0, "log": log}
            with (patch("lurker_lab.suites.freebsd.freebsd_guardian_file.capture_storage", return_value=(None, {"valid": True})),
                  self.assertRaisesRegex(RuntimeError, "blocked"),
                  partition_fixture(case, None, None, {}, {"assignments": []}, [])):
                self.fail("Unavailable CTL must not reach the partition test")
            self.assertEqual(case.cleanup, "clean")
            case.cleanup_operation.assert_not_called()

    def test_uncertain_creation_retains_the_transaction_without_another_action(self):
        recipe = freebsd_guardian_file_recipe("geli", "xfs", "device")
        case = Mock(recipe=recipe, retained=[])
        case.operation.return_value = {"status": "completed", "exit": 1}
        with (patch("lurker_lab.suites.freebsd.freebsd_guardian_file.capture_storage", return_value=(None, {"valid": True})),
              self.assertRaisesRegex(ValueError, "disk operation"),
              partition_fixture(case, None, None, {}, {"assignments": [], "transaction": "b" * 32}, [])):
            self.fail("Uncertain setup must retain the disk")
        self.assertEqual(case.cleanup, "retained")
        self.assertEqual(case.retained[0]["transaction"], "b" * 32)
        case.cleanup_operation.assert_not_called()

    def test_profile_runs_each_file_before_its_matching_device_case(self):
        catalog, rows = development_catalog(["freebsd"], "1" * 64, supported_operations("freebsd"), suite="freebsd-profile")
        selected = [row for row in rows if row["id"] == "F02"]
        self.assertEqual({row["key"] for row in selected},
                         {guardian_case_key(backend, filesystem, route) for backend in ("geli", "veracrypt")
                          for filesystem in ("xfs", "btrfs") for route in ("file", "device")})
        self.assertFalse(any("FreeBSD F02 routes" in gap for gap in other_qualification_gaps(rows)))
        missing = guardian_case_key("geli", "btrfs", "device")
        self.assertIn("1 FreeBSD F02 routes, starting with " + missing,
                      ";".join(other_qualification_gaps([row for row in rows if row["key"] != missing])))
        for row in selected:
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(required_capabilities(recipe), {"host.freebsd-guardian", "fuse.device-access"})
            identity, lock = SimpleNamespace(host_id="freebsd"), {}
            case, inputs, state = SimpleNamespace(recipe=recipe), object(), {}
            fixture = Path("/private/archive/fixtures") / BITCOIN["sha256"]
            device = "/device/" in row["key"]
            self.assertIs(recipe["parameters"].get("native_virtual_disk"), True if device else None)
            if device:
                self.assertEqual(row["requires"], [row["key"].replace("/device/", "/file/")])
            with patch("lurker_lab.suites.operations.freebsd_guardian_file_case") as run:
                execute_case(case, {"inputs": inputs, "state": state, "identity": identity,
                                    "archive": Path("/private/archive"), "lock": lock, "assigned_devices": ()})
                if device:
                    run.assert_called_once_with(case, inputs, identity, state, fixture, lock, ())
                else:
                    run.assert_called_once_with(case, inputs, identity, state, fixture, lock)

    def test_device_case_with_invalid_assignment_blocks_before_running(self):
        recipe = freebsd_guardian_file_recipe("geli", "xfs", "device")
        case = SimpleNamespace(recipe=recipe, planned={"key": recipe["key"]}, guard=Mock(), block=Mock(side_effect=RuntimeError))
        identity = SimpleNamespace(host_id="freebsd", system="FreeBSD", uid=1001)
        inputs = SimpleNamespace(tools_archive=Path("/private/tools.zip"))
        with (patch("platform.system", return_value="FreeBSD"), patch("os.getuid", return_value=1001),
              patch("os.geteuid", return_value=1001),
              patch("lurker_lab.suites.freebsd.freebsd_guardian_file.installed_candidate") as install):
            with self.assertRaises(RuntimeError):
                freebsd_guardian_file_case(case, inputs, identity, {}, None, {"uid": 1001}, ({"kind": "guest-disk"},))
            case.block.assert_called_once_with("device", {"capability": "assigned-freebsd-gpt-partition", "available": False})
            install.assert_not_called()

    def test_guardian_files_set_a_cipher_only_for_veracrypt(self):
        for backend, cipher in (("geli", []), ("veracrypt", ["--cipher", "aes"])):
            for filesystem, size in (("xfs", "512MiB"), ("btrfs", "4GiB")):
                with self.subTest(backend=backend, filesystem=filesystem):
                    vault = FreeBSDVaultStorage.__new__(FreeBSDVaultStorage)
                    vault.backend, vault.filesystem = backend, filesystem
                    vault.case, vault.inputs, vault.environment = Mock(), Mock(), {}
                    vault.sudo, vault.partition, vault.request = ["/usr/local/bin/sudo", "-n", "--"], None, {}
                    vault.source, vault.mountpoint = Path("/private/vault.img"), "/private/plain"
                    vault.fixture = Mock(return_value={"status": "prepared", "source": str(vault.source),
                                                       "mountpoint": vault.mountpoint})
                    vault.case.private_terminal_operation.side_effect = StopIteration
                    with self.assertRaises(StopIteration):
                        vault.exercise({})
                    argv = vault.case.private_terminal_operation.call_args.args[1]
                    self.assertEqual(argv, [*vault.sudo, "/usr/local/bin/lurker", "create", "--method", backend,
                                            *cipher, "--filesystem", filesystem, str(vault.source), "--size=" + size])

    def test_guardian_storage_selects_files_and_partitions_in_one_package_cycle(self):
        registered = supported_operations("freebsd")
        catalog, rows = development_catalog(["freebsd"], "1" * 64, registered, suite="freebsd-device-storage")
        planned = [row for row in rows if row["id"] == "V01"]
        self.assertEqual(len(rows), 44)
        self.assertEqual(len(planned), 36)
        virtual = [row["key"] for row in planned if catalog["recipes"][row["recipe_sha256"]]["parameters"].get("native_virtual_disk")]
        self.assertEqual(len(virtual), 18)
        self.assertEqual(virtual, [row["key"] for row in planned if "/device/" in row["key"]])
        self.assertEqual({row["key"] for row in planned}, {key for key in storage_scope_keys("freebsd") if "/V01/" in key})
        for row in (item for item in planned if "/device/" in item["key"]):
            recipe = catalog["recipes"][row["recipe_sha256"]]
            self.assertEqual(recipe["fixture"], "assigned-gpt-partition")
            self.assertIn("created-original-partition", row["assertions"])
            native = recipe["operation"] in {GELI_PARTITION_OPERATION, VERACRYPT_PARTITION_OPERATION}
            filesystem = recipe["parameters"]["filesystem"]
            backend = recipe["parameters"]["backend"]
            route = backend + "-" + ("ufs" if filesystem in ("ufs1", "ufs2") else filesystem)
            self.assertIn(f"verify-{route}-close-proven" if native else "verify-guardian-close-proven", row["assertions"])
            capabilities = {"fuse.device-access"} if filesystem in ("exfat", "ntfs") or backend == "veracrypt" else set()
            self.assertEqual(required_capabilities(recipe), capabilities if native else {"host.freebsd-guardian", "fuse.device-access"})
            self.assertEqual(required_tools(recipe), {"python", "cc"})
            if recipe["operation"] == VERACRYPT_PARTITION_OPERATION:
                checks = row["assertions"]
                self.assertLess(checks.index("original-headers-captured"), checks.index("write-original-" + route + "-mount"))
                self.assertLess(checks.index("verify-released"), checks.index("original-headers-preserved"))

    def test_guardian_storage_does_not_stage_a_device_without_a_partition_assignment(self):
        recipe = freebsd_guardian_storage_recipe("geli", "btrfs", "device")
        case = SimpleNamespace(recipe=recipe, block=Mock(side_effect=RuntimeError))
        identity = SimpleNamespace(host_id="freebsd")
        inputs = SimpleNamespace(tools_archive=Path("/private/tools.zip"))
        with (patch("lurker_lab.suites.freebsd.freebsd_guardian_storage.admit_bsd_veracrypt_case"),
              patch("lurker_lab.suites.freebsd.freebsd_guardian_storage.FreeBSDVaultStorage") as lifecycle):
            with self.assertRaises(RuntimeError):
                freebsd_guardian_storage_case(case, inputs, identity, {}, None, {}, ({"kind": "guest-disk"},))
            case.block.assert_called_once_with("device", {"capability": "assigned-freebsd-gpt-partition", "available": False})
            lifecycle.assert_not_called()

    def test_native_ufs_administrator_request_requires_its_original_partition_and_storage_action(self):
        device = {"kind": "guest-disk", "serial": "test-disk", "bytes": 3 << 30, "transport": "virtio",
                  "partition_uuid": "45821ceb-2be0-4e8c-816f-14f53baf9a40"}
        request = {"owner": {"uid": 1001}, "transaction": "a" * 32, "backend": "geli", "filesystem": "ufs1",
                   "product_commit": "b" * 40, "tools": "/archive/tools.zip", "tools_sha256": "c" * 64,
                   "cli_sha256": "d" * 64, "guardian_sha256": None, "pdf": "/archive/pdf",
                   "action": "prepare-storage", "assignments": [device]}
        with patch("lurker_lab.suites.freebsd.freebsd_guardian_file_admin.guard_owner", return_value=request["owner"]):
            self.assertEqual(guardian_file_request(request), request["owner"])
            self.assertEqual(guardian_file_request(request | {"backend": "veracrypt"}), request["owner"])
            for changed in ({"assignments": []}, {"backend": "cgd"}, {"action": "run"}, {"guardian_sha256": "e" * 64}):
                with self.subTest(changed=changed), self.assertRaises(ValueError):
                    guardian_file_request(request | changed)

    def test_ext4_partition_mount_binds_the_decrypted_extent_and_exact_geli_provider(self):
        source = Path('/dev/vtbd2p1')
        provider, target = str(source) + '.eli', '/srv/build/lurker/protected/lab/freebsd-guardian-fixtures/case/scratch/plain/mount'
        extent = 3 << 30
        partition = {'length_bytes': extent + 512}
        listing = (GELI_LISTING.replace('md0', source.name).replace('536870912', str(partition['length_bytes']))
                   .replace('536866816', str(extent)))
        header = bytearray(1024)
        header[0x38:0x3a] = b'\x53\xef'
        header[0x68:0x78] = b'\x12' * 16
        struct.pack_into('<I', header, 0x04, extent // 4096)
        struct.pack_into('<I', header, 0x18, 2)
        struct.pack_into('<II', header, 0x5c, 4, 0x40)
        packet = {'provider': provider, 'mount_source': provider, 'mountpoint': target, 'native_filesystem': 'ext2fs',
                  'native_fsid': 'aa' * 8, 'geom': listing, 'filesystem_facts': {'header': header.hex()}}
        bound = freebsd_partition_storage_binding(packet, source, target, 'ext4', partition, backend='geli')
        self.assertEqual(bound['provider_bytes'], extent)
        self.assertEqual(bound['inner']['filesystem_bytes'], extent)
        for changed in ({'provider': '/dev/vtbd2p2.eli'}, {'mount_source': '/dev/vtbd2p2.eli'},
                        {'native_filesystem': 'fusefs'}, {'mountpoint': target + '-other'}):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, 'original partition session'):
                freebsd_partition_storage_binding(packet | changed, source, target, 'ext4', partition, backend='geli')
        struct.pack_into('<I', header, 0x04, extent // 4096 - 1)
        with self.assertRaisesRegex(ValueError, 'extent'):
            freebsd_partition_storage_binding(packet | {'filesystem_facts': {'header': header.hex()}},
                                              source, target, 'ext4', partition, backend='geli')

    def test_veracrypt_partition_ufs_checks_the_original_md_vnode_and_physical_extent(self):
        source, provider, target = Path('/dev/vtbd2p1'), '/dev/md7', '/srv/build/lurker/protected/lab/test/plain/mount'
        partition = {'length_bytes': (3 << 30) + 512}
        extent = partition['length_bytes'] - (256 << 10)
        backing = {'device': 41, 'inode': 44, 'mode': 0o100600, 'uid': 0, 'gid': 0, 'links': 1, 'bytes': extent}
        geom = (f'Geom name: md7\nProviders:\n1. Name: md7\nMediasize: {extent}\nSectorsize: 512\n'
                f'Mode: r1w1e1\ntype: vnode\naccess: read-write\nlength: {extent}\nident: MD-DEV41-INO44\nunit: 7\n')
        profile = expected_veracrypt_profile('aes')
        engine = f'Volume: {source}\nVirtual Device: {provider}\n' + '\n'.join(
            f'{name}: {profile[key]}' for name, key in PROFILE_FIELDS.items())
        listing = UFS_LISTING.replace('size\t131071', f'size\t{extent // 4096}')
        fsid = freebsd_ufs2_identity(listing, extent, partition=True, veracrypt=True)['mount_id'].removeprefix('fsid:')
        packet = {'provider': provider, 'mount_source': provider, 'mountpoint': target, 'native_filesystem': 'ufs',
                  'native_fsid': fsid, 'geom': geom, 'engine': engine, 'md_backing': backing,
                  'filesystem_facts': {'superblock': listing}}
        bound = freebsd_partition_storage_binding(packet, source, target, 'ufs2', partition, backend='veracrypt')
        self.assertEqual((bound['provider_bytes'], bound['veracrypt_profile']), (extent, profile))
        for changed in ({'geom': geom.replace('INO44', 'INO43')}, {'md_backing': backing | {'bytes': extent + 512}},
                        {'engine': engine.replace(str(source), '/dev/vtbd2p2')}):
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                freebsd_partition_storage_binding(packet | changed, source, target, 'ufs2', partition, backend='veracrypt')

    def test_each_original_marker5_session_must_supply_terminal_proof(self):
        request = {"backend": "geli", "filesystem": "btrfs", "product_commit": "1" * 40, "cli_sha256": "2" * 64,
                   "guardian_sha256": "3" * 64}
        initial = {"paper.pdf": BITCOIN["sha256"], "page.txt": hashlib.sha256(PAGE).hexdigest()}
        final = initial | {"page.txt": hashlib.sha256(PAGE + PAGE_APPEND).hexdigest(),
                           "second.txt": hashlib.sha256(SECOND_FILE).hexdigest()}
        commands = [{"action": action, "exit_code": 0, "timed_out": False, "prompts": prompts}
                    for action, prompts in (("create", 2), ("mount", 1), ("unmount", 0), ("mount", 1), ("unmount", 0),
                                            ("mount", 1), ("unmount", 0))]
        for index in (2, 4, 6):
            commands[index]["guardian_close"] = {"guardian_protocol": "freebsd-lkl-guardian-5", "session": f"session-{index}",
                                                   "live_running_query": True, "session_retired": True, "provider_released": True,
                                                   "terminal": {"filesystem": 3, "component_sha256": request["guardian_sha256"],
                                                                "uid": 1001, "state": 7, "flags": 127, "checks": 1023,
                                                                "wait_kind": 1, "wait_value": 0, "sequence": 100,
                                                                "status": [1, 2], "provider": [4, 5, 6, 7], "native_fsid": [7, 8],
                                                                "guardian_pid": 45, "worker_pid": 46}}
        facts = {"os": "FreeBSD", "commit": request["product_commit"], "binary_sha256": request["cli_sha256"],
                 "backend": "geli", "filesystem": "btrfs", "credential": "password", "sudo_cli": True,
                 "source_kind": "file-container", "status": "passed", "mount_remaining": False, "commands": commands,
                 "input_sha256": initial, "write_sha256": initial, "append_sha256": final, "verify_sha256": final,
                 "initial_root_metadata": {"uid": 1001, "gid": 1001, "mode": "0o700"}}
        reported = {"status": "observed", "exit": 0, "facts": facts}
        self.assertEqual(guardian_file_checks(reported, request, 1001, 1001), (True, True, True))
        for field, value in (("session", "session-2"), ("live_running_query", False), ("terminal", {})):
            with self.subTest(field=field):
                altered = deepcopy(reported)
                altered["facts"]["commands"][4]["guardian_close"][field] = value
                self.assertEqual(guardian_file_checks(altered, request, 1001, 1001), (True, False, True))

        uuid = "60e634a2-9acd-4c08-99fa-dd84c0e50836"
        assigned = {"kind": "guest-disk", "serial": "sample", "bytes": 8589934592, "partition_uuid": uuid, "transport": "virtio"}
        partition = {"medium": "guest-disk", "serial": "sample", "disk_bytes": 8589934592,
                     "partition_uuid": uuid, "transport": "virtio", "offset_bytes": 1048576}
        device_request = request | {"backend": "veracrypt", "assignments": [assigned]}
        device = deepcopy(reported) | {"partition": partition}
        device["facts"].update(backend="veracrypt", source_kind="device")
        for action in device["facts"]["commands"]:
            if "guardian_close" in action:
                action["guardian_close"].update(partition=dict(partition), device_flush_protocol=1)
        self.assertEqual(guardian_file_checks(device, device_request, 1001, 1001), (True, True, True))
        last = device["facts"]["commands"][6]["guardian_close"]
        last["device_flush_protocol"] = True
        self.assertEqual(guardian_file_checks(device, device_request, 1001, 1001), (True, False, True))
        last["device_flush_protocol"] = 1
        last["partition"]["offset_bytes"] += 512
        self.assertEqual(guardian_file_checks(device, device_request, 1001, 1001), (True, False, True))

    def test_administrator_program_only_accepts_the_frozen_regular_file_selection(self):
        compile(administrator_guardian_file_source(), "guardian-admin", "exec")
        request = {"transaction": "1" * 32, "product_commit": "2" * 40, "tools_sha256": "3" * 64,
                   "cli_sha256": "4" * 64, "guardian_sha256": "5" * 64, "backend": "geli", "filesystem": "xfs",
                   "owner": {}, "action": "run", "tools": "/inputs/tools.zip", "pdf": "/inputs/bitcoin.pdf"}
        with patch("lurker_lab.suites.freebsd.freebsd_guardian_file_admin.guard_owner", return_value={}) as guard:
            self.assertEqual(guardian_file_request(request), {})
            guard.assert_called_once_with({})
            with self.assertRaises(ValueError):
                guardian_file_request(request | {"device": "/dev/da1p1"})
            for action in ("prepare-storage", "retire-storage"):
                self.assertEqual(guardian_file_request(request | {"action": action}), {})
                with self.assertRaisesRegex(ValueError, "bounded, distinct site assignments"):
                    guardian_file_request(request | {"action": action, "assignments": [{}]})
            with self.assertRaisesRegex(ValueError, "requires site assignments"):
                guardian_file_request(request | {"action": "verify-storage-partition"})

    def test_administrator_uses_only_observed_site_partitions(self):
        fields = {"kind": "guest-disk", "bytes": 8589934592, "transport": "virtio",
                  "partition_uuid": "60e634a2-9acd-4c08-99fa-dd84c0e50836"}
        first, second = (fields | {"serial": name} for name in ("first", "second"))
        request = {"assignments": [second, first], "backend": "geli", "filesystem": "xfs"}
        identity = {"source": "/dev/vtbd1p1"}
        with patch("lurker_lab.suites.freebsd.freebsd_guardian_file_admin.original_partition", side_effect=(ValueError, identity)) as observe:
            self.assertEqual(choose_partition(Path("/private/transaction"), request, 1001),
                             {"uid": 1001, "backend": "geli", "filesystem": "xfs", "assignment": second, "identity": identity})
            self.assertEqual([call.args[1]["assignment"] for call in observe.call_args_list], [first, second])
