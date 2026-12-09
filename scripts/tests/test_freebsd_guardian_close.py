"""Verify the marker-5 evidence parser against rejected and completed states."""

import json
from pathlib import Path
import runpy
import stat
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


SCRIPT = Path(__file__).resolve().parents[1] / "test-freebsd-guardian-close.py"
OBSERVE = runpy.run_path(str(SCRIPT))
FRAME = OBSERVE["guardian_frame"]
QUERY = OBSERVE["live_query"]
CLOSE = OBSERVE["close_volume"]
RUN_PARTITION = OBSERVE["run_partition_cli"]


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
            execv.assert_called_once_with(binary, [str(binary), "create", "--type", "veracrypt", "--color=never",
                                                   "--filesystem", "xfs", "--force", str(source)])
