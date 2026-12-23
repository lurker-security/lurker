"""Verify the marker-5 evidence parser against rejected and completed states."""

import json
from pathlib import Path
import runpy
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch
from uuid import UUID


SCRIPT = Path(__file__).resolve().parents[2] / "cases/test-freebsd-guardian-close.py"
OBSERVE = runpy.run_path(str(SCRIPT))
FRAME = OBSERVE["guardian_frame"]
QUERY = OBSERVE["live_query"]
CLOSE = OBSERVE["close_volume"]
RUN_PARTITION = OBSERVE["run_partition_cli"]


class GuardianRegistryTests(unittest.TestCase):
    def test_live_lease_and_file_administrator_use_the_installed_guardian(self):
        from lurker_lab.common.recipes.filesystem_delivery import FREEBSD_BINARY
        from lurker_lab.suites.freebsd.freebsd_guardian_file_admin import GUARDIAN

        self.assertEqual(OBSERVE["COMPONENT"], Path("/usr/local") / FREEBSD_BINARY)
        self.assertEqual(GUARDIAN, str(OBSERVE["COMPONENT"]))

    def test_shared_runtime_parents_are_rejected(self):
        path = OBSERVE["REGISTRY"]
        shared = Path("/var/run/lurker-run")
        check = OBSERVE["protected"]
        metadata = {shared: (0, 0o700)}

        def inspect(entry):
            uid, mode = metadata.get(entry, (0, 0o700))
            return SimpleNamespace(st_mode=stat.S_IFDIR | mode, st_uid=uid)

        with patch.object(Path, "resolve", return_value=path), patch.object(Path, "lstat", inspect), \
             patch.object(Path, "is_dir", return_value=True):
            self.assertEqual(check(path, directory=True), path)
            for entry, values in ((shared, (0, 0o1777)), (shared, (0, 0o777)), (shared, (50, 0o1777)),
                                  (path.parent, (0, 0o1777)), (path, (0, 0o770))):
                with patch.dict(metadata, {entry: values}), self.assertRaises(ValueError):
                    check(path, directory=True)


def record(state):
    frame = bytearray(512)
    frame[:4] = b"LFG2"
    struct.pack_into(">HHIH", frame, 4, 2, 32, 512, state)
    struct.pack_into(">IIQQ", frame, 16, 127 if state == 7 else 0, 0, 1023, 1023 if state == 7 else 0)
    frame[40:72] = b"a" * 32
    struct.pack_into(">13Q", frame, 104, 1001, 48, 897, 9, 49, 898, 1, 6, 7, 8, 9, 512, 10)
    struct.pack_into(">IIQQ", frame, 208, 2, 3, 11, 12)
    frame[248:280] = b"b" * 32
    struct.pack_into(">IIQ", frame, 280, 1 if state == 7 else 0, 0, state + 1)
    return frame


class GuardianCloseTests(unittest.TestCase):
    def test_terminal_frame_projects_only_native_completion_facts(self):
        held = FRAME(record(7), 7)
        self.assertEqual((held["state"], held["flags"], held["checks"], held["wait_kind"], held["wait_value"]),
                         (7, 127, 1023, 1, 0))
        self.assertEqual(held["native_fsid"], [11, 12])
        self.assertEqual(held["provider"], [8, 9, 512, 10])
        self.assertNotIn("nonce", json.dumps(held))

    def test_provisional_or_incomplete_close_is_refused(self):
        with self.assertRaises(ValueError):
            FRAME(record(6), 7)
        for offset in (19, 39, 283, 287, 303, 511):
            with self.subTest(offset=offset):
                incomplete = record(7)
                incomplete[offset] ^= 1
                with self.assertRaises(ValueError):
                    FRAME(incomplete, 7)

    def test_query_refuses_a_different_live_guardian_or_saved_context(self):
        context = record(2)
        running = FRAME(context, 2)
        lease = {"running_context": list(context)}
        response = {"verified": True, "rpc": "query", "state": 2, "error": 0, "rpc_uid": 0, "guardian_uid": 0,
                    **{name: running[name] for name in ("uid", "guardian_pid", "worker_pid", "native_fsid")}}
        argv = ["/usr/local/sbin/guardian", "--rpc-root-bound-v2", "/guardian", "query"]
        native = Mock(return_value=json.dumps(response).encode())
        with patch.dict(QUERY.__globals__, {"native": native}):
            QUERY(argv[0], argv[2], lease, running)
            native.assert_called_once_with(argv, data=bytes(context))
            native.return_value = json.dumps(response | {"worker_pid": 50}).encode()
            with self.assertRaises(ValueError):
                QUERY(argv[0], argv[2], lease, running)
            with self.assertRaises(ValueError):
                QUERY(argv[0], argv[2], lease, running | {"sequence": 1})

    def test_close_requires_the_canonical_geli_backing_path_in_the_session(self):
        source, target = Path("/fixture/vault.img"), Path("/fixture/mount")
        component = OBSERVE["COMPONENT"]
        directory = OBSERVE["REGISTRY"] / "guardian-session"
        provider = "/dev/md0.eli"
        lease = {"source": str(source), "target": str(target), "filesystem": "btrfs", "payload_uid": 1001,
                 "directory": str(directory), "component": str(component), "provider": {"path": provider}}
        session = {"id": "session", "mapped": provider, "freebsd_guardian": lease, "backing": "md0"}
        active_session = Mock(return_value=(directory / "session.json", session))
        with (patch.dict(CLOSE.__globals__, {"active_session": active_session, "protected": lambda path, **kw: path}),
              patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFCHR)),
              patch.object(Path, "resolve", side_effect=ValueError("backing passed")) as resolve):
            with self.assertRaisesRegex(ValueError, "original backing"):
                CLOSE(source, target, "geli", "btrfs", 1001)
            resolve.assert_not_called()
            session["backing"] = "/dev/md0"
            with self.assertRaisesRegex(ValueError, "backing passed"):
                CLOSE(source, target, "geli", "btrfs", 1001)
            resolve.assert_called_once_with(strict=True)

    def test_superblock_requires_the_original_read_only_provider_and_uuid(self):
        provider = Path("/dev/md7.eli")
        identity = UUID("5ceb98e6-d86b-49d9-ad44-12fb3df69d6b")
        node = SimpleNamespace(st_mode=stat.S_IFCHR | 0o600, st_uid=0, st_dev=8, st_ino=9, st_rdev=10)
        read = OBSERVE["guardian_superblock"]
        for kind, offset, magic_at, magic in (("xfs", 0, 0, b"XFSB"), ("btrfs", 65536, 64, b"_BHRfS_M")):
            with self.subTest(kind=kind):
                packet = bytearray(4096)
                packet[magic_at:magic_at + len(magic)] = magic
                packet[32:48] = identity.bytes
                with (patch("os.open", return_value=31) as opened, patch("os.close") as closed,
                      patch("os.fstat", return_value=node), patch.object(Path, "lstat", return_value=node) as current,
                      patch("os.pread", return_value=bytes(packet)) as pread):
                    self.assertEqual(read(provider, kind, [8, 9, 536870400, 10]), str(identity))
                    self.assertEqual(pread.call_args_list, [call(31, 4096, offset), call(31, 4096, offset)])
                    self.assertEqual(opened.call_args.args[1] & 3, 0)
                    closed.assert_called_once_with(31)
                    current.return_value = SimpleNamespace(**(vars(node) | {"st_rdev": 11}))
                    with self.assertRaisesRegex(ValueError, "changed during"):
                        read(provider, kind, [8, 9, 536870400, 10])
                    pread.return_value = bytes(4096)
                    with self.assertRaisesRegex(ValueError, "assigned filesystem"):
                        read(provider, kind, [8, 9, 536870400, 10])

    def test_partition_create_requires_a_fresh_original_identity_and_device_flush(self):
        identity = {"partition_uuid": "test-uuid", "serial": "test-disk", "offset_bytes": 512,
                    "sector_bytes": 512, "length_bytes": 512 * 1024**2, "source_identity": {"rdev": 8}}
        self.assertEqual(OBSERVE["physical_binding"](identity), {"rdev": 8, "bytes": 512 * 1024**2,
                        "metadata_id": "gpt:test-uuid;disk:test-disk;offset:512;sector:512"})
        assignment = {"serial": "test-disk"}
        claim = {"identity": identity, "assignment": assignment, "filesystem": "xfs"}
        binary, source, target = map(Path, ("/usr/local/bin/lurker", "/dev/vtbd1p1", "/owned/scratch/mount"))
        observe = Mock(return_value=identity | {"offset_bytes": 1024})
        flush = Mock(return_value=1)
        with (patch.dict(RUN_PARTITION.__globals__, {"veracrypt_device_flush": flush}),
              patch("os.execv") as execv):
            with self.assertRaisesRegex(ValueError, "partition changed"):
                RUN_PARTITION("create", binary, source, target, "veracrypt", "xfs", 501, claim, observe)
            execv.assert_not_called()
            observe.return_value = identity
            flush.side_effect = ValueError("device-flush protocol missing")
            with self.assertRaisesRegex(ValueError, "device-flush"):
                RUN_PARTITION("create", binary, source, target, "veracrypt", "xfs", 501, claim, observe)
            execv.assert_not_called()
            flush.side_effect = None
            RUN_PARTITION("create", binary, source, target, "veracrypt", "xfs", 501, claim, observe)
            execv.assert_called_once_with(binary, [str(binary), "create", "--method", "veracrypt", "--color=never",
                                                   "--filesystem", "xfs", "--force", str(source)])

    def test_partition_auto_mount_keeps_the_original_guarded_assignment(self):
        identity = {"source": "/dev/vtbd1p1", "offset_bytes": 2048}
        claim = {"identity": identity, "assignment": {"serial": "test-disk"}, "filesystem": "xfs"}
        binary, source, target = map(Path, ("/usr/local/bin/lurker", identity["source"], "/owned/scratch/mount"))
        directory = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=501)
        observe = Mock(return_value=identity | {"offset_bytes": 4096})
        with (patch.object(Path, "lstat", return_value=directory), patch.object(Path, "iterdir", return_value=iter(())),
              patch("os.path.ismount", return_value=False), patch("os.execv") as execv):
            with self.assertRaisesRegex(ValueError, "partition changed"):
                RUN_PARTITION("mount", binary, source, target, "geli", "xfs", 501, claim, observe, auto_mount=True)
            execv.assert_not_called()
            observe.return_value = identity
            RUN_PARTITION("mount", binary, source, target, "geli", "xfs", 501, claim, observe, auto_mount=True)
            execv.assert_called_once_with(binary, [str(binary), "mount", "--color=never",
                                                   str(source), str(target)])
