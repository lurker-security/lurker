"""Offline controls for the Linux LUKS sector suite. Never launch crypto or mount tools."""

import errno
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

source = Path(__file__).resolve().parents[2] / "cases/test-linux-luks-sectors.py"
spec = importlib.util.spec_from_file_location("luks_sectors", source)
sectors = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sectors)


def luks2_dump():
    return {
        "keyslots": {slot: {"type": "luks2", "key_size": 64, "kdf": {
            "type": "argon2id", "time": 8, "memory": 1048576, "cpus": 4, "salt": "private",
        }} for slot in ("0", "1")},
        "segments": {"0": {"type": "crypt", "size": "dynamic", "iv_tweak": "0", "sector_size": 4096,
                           "encryption": "aes-xts-plain64", "offset": "16777216"}},
        "digests": {"0": {"keyslots": ["0", "1"], "segments": ["0"], "digest": "private"}},
        "tokens": {},
        "config": {"json_size": "12288", "keyslots_size": "16744448"},
    }


class Profiles(unittest.TestCase):
    def test_mounts_use_a_verified_private_user_runtime_or_the_private_fixture(self):
        with tempfile.TemporaryDirectory() as top:
            work = Path(top).resolve()
            runtime = work / "runtime"
            self.assertEqual(sectors.mount_parent(work, runtime), work)
            runtime.mkdir(mode=0o700)
            self.assertEqual(sectors.mount_parent(work, runtime), runtime)
            alias = work / "alias"
            alias.symlink_to(runtime)
            with self.assertRaises(sectors.Check):
                sectors.mount_parent(work, alias)
            runtime.chmod(0o755)
            with self.assertRaises(sectors.Check):
                sectors.mount_parent(work, runtime)

    def test_calibrated_profiles_for_each_geometry(self):
        for method, unit in (("luks1", 512), ("luks2", 512), ("luks2", 4096)):
            for cipher in ("aes", "serpent", "twofish"):
                with self.subTest(method=method, unit=unit, cipher=cipher):
                    args = sectors.format_args(method, cipher, unit)
                    self.assertEqual(method, args[args.index("--type") + 1])
                    self.assertEqual(cipher + "-xts-plain64", args[args.index("-c") + 1])
                    self.assertEqual("512", args[args.index("-s") + 1])
                    self.assertIn("--use-urandom", args)
                    self.assertEqual("10000" if cipher == "serpent" else "5000", args[args.index("-i") + 1])
                    self.assertNotIn("--pbkdf-force-iterations", args)
                    if method == "luks1":
                        self.assertIn("sha512", args)
                        self.assertIn("pbkdf2", args)
                        self.assertNotIn("--sector-size", args)
                        self.assertNotIn("--pbkdf-memory", args)
                    else:
                        self.assertEqual(str(unit), args[args.index("--sector-size") + 1])
                        self.assertIn("argon2id", args)
                        self.assertEqual("2097152" if cipher == "serpent" else "1048576",
                                         args[args.index("--pbkdf-memory") + 1])
                        if cipher != "aes":
                            self.assertEqual("4", args[args.index("--pbkdf-parallel") + 1])
        with self.assertRaises(sectors.Check):
            sectors.format_args("luks1", "aes", 4096)

    def test_luks1_offsets_in_512_byte_sectors(self):
        dump = (b"Version: 1\nCipher name: twofish\nCipher mode: xts-plain64\nHash spec: sha512\n"
                b"Payload offset:\t4096\nMK bits: 512\nKey Slot 0: ENABLED\n\tIterations:\t1234567\n"
                b"Key Slot 1: ENABLED\n\tIterations:\t9876543\nKey Slot 2: DISABLED\n")
        offset, backup, slots = sectors.metadata(dump, "luks1", "twofish", 512)
        self.assertEqual(offset, 2 * 1024**2)
        self.assertIsNone(backup)
        self.assertEqual([1234567, 9876543], [slot["iterations"] for slot in slots])
        for mutation in (b"sha512", b"xts-plain64", b"twofish", b"9876543"):
            with self.assertRaises(sectors.Check):
                sectors.metadata(dump.replace(mutation, b"1"), "luks1", "twofish", 512)

    def test_luks2_cost_projection_and_binding(self):
        raw = json.dumps(luks2_dump()).encode()
        result = sectors.metadata(raw, "luks2", "aes", 4096)
        self.assertEqual(result[:2], (16 * 1024**2, 16384))
        self.assertEqual([8, 8], [slot["time"] for slot in result[2]])
        self.assertNotIn("private", repr(result))
        for before, after in ((b"1048576", b"32768"), (b"argon2id", b"pbkdf2"), (b"16777216", b"16777217"),
                              (b"4096", b"512"), (b"xts-plain64", b"xts-plain"), (b'["0", "1"]', b'["0"]')):
            with self.subTest(before=before), self.assertRaises(sectors.Check):
                sectors.metadata(raw.replace(before, after), "luks2", "aes", 4096)


class Controls(unittest.TestCase):
    def setUp(self):
        self.work = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.args = SimpleNamespace(work_dir=self.work, method="luks2", sector_size=4096,
                                    cipher="aes", provider=self.work / "lurker-luks")
        self.probe = sectors.Probe(self.args, {"passed": [], "refused": []})
        self.enterContext(mock.patch.object(sectors.subprocess, "run", side_effect=AssertionError))
        self.enterContext(mock.patch.object(sectors.subprocess, "Popen", side_effect=AssertionError))
        self.enterContext(mock.patch.object(os, "getuid", return_value=1001))
        self.enterContext(mock.patch.object(os, "geteuid", return_value=1001))

    def test_existing_file_and_root_are_refused_before_probes(self):
        self.enterContext(mock.patch.object(os, "uname", return_value=SimpleNamespace(sysname="Linux")))
        existing = self.work / "source.img"
        existing.write_bytes(b"existing")
        with mock.patch.object(sectors, "verify_user"), mock.patch.object(sectors, "trusted") as tool:
            with mock.patch.object(os, "getuid", return_value=0):
                self.assertEqual(sectors.evaluate(self.args)["reason"], "login-user-only")
            self.assertEqual(sectors.evaluate(self.args)["reason"], "private-empty-directory-required")
            tool.assert_not_called()
        self.assertEqual(existing.read_bytes(), b"existing")

    def test_no_untrusted_output_or_exception_text(self):
        with mock.patch.object(sectors.Probe, "preflight", side_effect=OSError("private bytes")):
            report = sectors.evaluate(self.args)
        self.assertEqual("ERROR", report["status"])
        self.assertNotIn("private", json.dumps(report))
        self.assertNotIn(str(self.work), json.dumps(report))

    def test_worker_identity_includes_saved_and_filesystem_ids(self):
        status = ("Uid: 1001 1001 1001 1001\nGid: 1002 1002 1002 1002\n"
                  "CapEff: 0\nCapPrm: 0\nCapAmb: 0\nCapInh: 0\nNoNewPrivs: 1\nSeccomp: 2\n")
        with mock.patch.object(os, "getgid", return_value=1002), mock.patch.object(Path, "read_text") as read:
            read.return_value = status
            sectors.verify_user(123)
            for before, after in (("1001\n", "0\n"), ("1002 1002 1002", "1002 1002 0"),
                                  ("CapPrm: 0", "CapPrm: 8"), ("Seccomp: 2", "Seccomp: 0")):
                read.return_value = status.replace(before, after)
                with self.assertRaises(sectors.Check):
                    sectors.verify_user(123)

    def test_mount_identity_must_match_before_cleanup(self):
        line = (rb"31 1 0:53 / /private\040raw rw,nosuid,nodev,noexec - fuse.lurker-luks "
                rb"lurker-luks rw,user_id=1001,group_id=1002" + b"\n")
        with mock.patch.object(Path, "read_bytes") as read:
            read.return_value = line
            self.assertEqual(sectors.mount_id("/private raw", "rw"), (b"31", b"0:53"))
            self.assertIsNone(sectors.mount_id("/other raw", "rw"))
            for changed in (line * 2, line.replace(b"nodev", b"dev"), line.replace(b"1001", b"1000"),
                            line.replace(b"rw,", b"rw,allow_other,"), line.replace(b"rw,", b"ro,")):
                read.return_value = changed
                with self.assertRaises(sectors.Check):
                    sectors.mount_id("/private raw", "rw")

    def test_reference_is_bound_to_one_whole_loop_and_inode(self):
        current = self.work.stat()
        record = {"name": "/dev/loop257", "ro": False, "autoclear": True, "offset": 0,
                  "sizelimit": 0, "back-ino": current.st_ino,
                  "back-maj:min": f"{os.major(current.st_dev)}:{os.minor(current.st_dev)}"}
        self.assertTrue(sectors.loop_matches(record, current, "loop257"))
        for mutation in ({"back-ino": 0}, {"offset": 1024}, {"ro": True}, {"autoclear": False},
                         {"back-maj:min": "999:99"}, {"name": "/dev/loop258"}, {"sizelimit": 4096}):
            self.assertFalse(sectors.loop_matches(record | mutation, current, "loop257"))

    def test_wrong_key_is_distinct_from_a_crash_or_a_missing_dependency(self):
        refusal = b"lurker-luks: unlock refused\n"
        sectors.check_exit(1, refusal, True, False)
        sectors.check_exit(0, b"", False, False)
        for code, output in ((-11, refusal), (0, b""), (1, b"private"), (1, b"private FUSE mount failed\n")):
            with self.assertRaises(sectors.Check):
                sectors.check_exit(code, output, True, False)
        with self.assertRaises(sectors.Check):
            sectors.check_exit(0, b"unexpected output", False, False)

    def test_range_checks_reject_silent_growth_and_io_errors(self):
        for operation in (lambda: 1, mock.Mock(side_effect=OSError(errno.EIO, "I/O error"))):
            with self.assertRaises(sectors.Check):
                sectors.denied(operation, "growth")
        sectors.denied(mock.Mock(side_effect=OSError(errno.ENOSPC, "past end")), "growth")

    def test_both_geometries_have_adjacent_and_crossing_writes_with_intact_margins(self):
        for unit in (512, 4096):
            size = 128 * unit
            with self.subTest(unit=unit), tempfile.TemporaryFile(dir=self.work) as stream:
                fd = stream.fileno()
                original = sectors.windows(size, unit)
                self.assertEqual(len(original), 4)
                self.assertIn(0, original)
                self.assertIn(size - 3 * unit, original)
                for offset, block in original.items():
                    self.assertEqual(len(block), 3 * unit)
                    self.assertEqual(offset % unit, 0)
                    os.pwrite(fd, block, offset)
                sectors.verify_reads(fd, original, unit, size)
                changed = original.copy()
                sectors.rewrite(fd, changed, unit)
                sectors.verify_reads(fd, changed, unit, size)
                for offset, block in changed.items():
                    self.assertNotEqual(block, original[offset])
                    self.assertEqual(block[1:unit-11], original[offset][1:unit-11])
                    self.assertEqual(block[unit+302:2*unit], original[offset][unit+302:2*unit])
                os.pwrite(fd, bytes([changed[0][0] ^ 1]), 0)
                with self.assertRaises(sectors.Check):
                    sectors.verify_reads(fd, changed, unit, size)

    def test_header_digest_covers_backup_and_keyslot_area(self):
        with self.probe.image.open("xb+") as stream:
            stream.truncate(131072)
            self.probe.fd = stream.fileno()
            self.probe.source = os.fstat(self.probe.fd)
            self.probe.offset = 65536
            self.probe.header_digest = sectors.digest(self.probe.fd, self.probe.offset)
            os.pwrite(self.probe.fd, b"A", 65536)
            self.probe.unchanged()
            for offset in (0, 16384, 65535):
                os.pwrite(self.probe.fd, b"!", offset)
                with self.assertRaises(sectors.Check):
                    self.probe.unchanged()
                os.pwrite(self.probe.fd, b"\0", offset)

    def test_refusal_releases_only_its_verified_disconnected_mount(self):
        self.probe.provider = self.args.provider
        self.probe.tools = {"fusermount3": "checked-unmounter"}
        self.probe.image.touch(mode=0o600)
        self.enterContext(mock.patch.object(os, "getuid", return_value=self.probe.image.stat().st_uid))
        self.enterContext(mock.patch.object(self.probe, "unchanged"))
        self.enterContext(mock.patch.object(sectors, "mount_id",
                                            side_effect=[None, (b"31", b"0:53"), (b"31", b"0:53"), None]))
        command = self.enterContext(mock.patch.object(sectors, "command"))

        def fake_worker(argv, **kwargs):
            raw = argv[-2]
            mounted = raw.parent / "crypto-mount"
            mounted.touch(mode=0o600)
            mounted.write_bytes(b"31\n")
            for marker in ("ready", "stopped"):
                (raw.parent / (".crypto-" + marker + ".tmp")).touch(mode=0o600)
            return SimpleNamespace(poll=lambda: 1, wait=lambda **_: 1, stdin=io.BytesIO(),
                                   stdout=io.BytesIO(b"lurker-luks: unlock refused\n"))

        launched = self.enterContext(mock.patch.object(sectors.subprocess, "Popen", side_effect=fake_worker))
        with self.probe.serve(b"private\0bytes", refuse=True):
            pass
        argv = launched.call_args.args[0]
        self.assertEqual(argv[0], self.args.provider)
        self.assertNotIn("private\\x00bytes", repr(argv))
        self.assertEqual(list(self.work.iterdir()), [self.probe.image])
        command.assert_called_once_with("checked-unmounter", "-u", argv[-2], status="FAIL")

    def test_cli_stock_commands_pass_credentials_only_through_stdin(self):
        self.probe.crypt = "stock"
        self.probe.image.touch(mode=0o600)
        self.enterContext(mock.patch.object(sectors, "digest", return_value=b"unchanged"))
        self.enterContext(mock.patch.object(self.probe, "same_image"))
        self.probe.fd = 42
        values = [b"", b"", json.dumps(luks2_dump()).encode(), b"6de87c4d-0bc1-4bb6-bb59-20e602f05f77\n"]
        with mock.patch.object(sectors, "command", side_effect=values) as command:
            self.probe.prepare(b"private password", b"private\0\nkey")
        calls = command.call_args_list
        self.assertEqual([c.args[1] for c in calls], ["luksFormat", "luksAddKey", "luksDump", "luksUUID"])
        self.assertEqual(calls[0].kwargs["data"], b"private password")
        self.assertEqual(calls[1].kwargs["data"], b"private passwordprivate\0\nkey")
        for call in calls:
            self.assertEqual(call.args[0], "stock")
            self.assertNotIn("private password", repr(call.args))
            self.assertNotIn("private\\x00", repr(call.args))
        self.assertNotIn("private", json.dumps(self.probe.report))

    def test_reference_and_worker_are_never_open_together(self):
        # Substitute ordinary files for both implementations to test scheduling
        # and comparison logic only. These bytes are not qualification data.
        self.enterContext(mock.patch.object(sectors, "SIZE", 128 * 4096))
        self.enterContext(mock.patch.object(sectors.Probe, "preflight"))
        self.enterContext(mock.patch.object(sectors.Probe, "unchanged"))
        self.enterContext(mock.patch.object(sectors, "denied"))
        self.enterContext(mock.patch.object(os, "posix_fallocate", create=True,
                                            side_effect=lambda fd, start, end: os.ftruncate(fd, end)))
        view = self.enterContext(tempfile.TemporaryFile(dir=self.work))
        history = []
        keys = []

        def prepare(probe, password, binary):
            probe.offset, probe.copy_bytes, probe.size = 16384 * 2, 16384, sectors.SIZE - 32768
            keys.extend((password, binary))

        def reference(probe, key, slot, samples, write):
            self.assertEqual(key, keys[slot])
            history.append(("stock", slot, write))
            for offset, data in samples.items():
                if write:
                    os.pwrite(view.fileno(), data, offset)
                else:
                    self.assertEqual(os.pread(view.fileno(), len(data), offset), data)

        @contextmanager
        def worker(probe, key, *, refuse=False, access="rw", **kwargs):
            if refuse:
                yield None
                return
            history.append(("open", keys.index(key), access))
            yield view.fileno()
            history.append(("close", keys.index(key), access))

        self.enterContext(mock.patch.object(sectors.Probe, "prepare", prepare))
        self.enterContext(mock.patch.object(sectors.Probe, "serve", worker))
        self.enterContext(mock.patch.object(sectors.Probe, "reference", reference))
        report = sectors.evaluate(self.args)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["cleanup"], "clean")
        self.assertEqual(report["refused"], ["stale-inode", "wrong-version", "partial-final-unit", "damaged-primary",
                                            "damaged-secondary", "wrong-password", "wrong-binary-after-nul"])
        self.assertEqual(history, [
            ("stock", 0, True), ("open", 0, "rw"), ("close", 0, "rw"), ("stock", 0, False),
            ("stock", 1, True), ("open", 1, "rw"), ("close", 1, "rw"), ("stock", 1, False),
            ("open", 0, "ro"), ("close", 0, "ro"),
        ])

    def test_unverified_mapper_is_neither_written_nor_closed(self):
        self.probe.sudo, self.probe.crypt, self.probe.tools = ["sudo"], "stock", {"dd": "dd"}
        self.probe.fd = 42
        self.enterContext(mock.patch.object(self.probe, "unchanged"))
        self.enterContext(mock.patch.object(sectors, "present", return_value=False))
        command = self.enterContext(mock.patch.object(sectors, "command"))
        old, other = (1, 2, "loop111"), (1, 3, "loop111")
        self.enterContext(mock.patch.object(self.probe, "mapping", side_effect=[old, other, other]))
        with self.assertRaises(sectors.Check):
            self.probe.reference(b"private", 1, {0: bytes(3 * 4096)}, write=True)
        self.assertEqual(command.call_count, 1)
        self.assertEqual(command.call_args.args[:3], ("sudo", "stock", "open"))
        self.assertNotIn(b"private", command.call_args.args)

    def test_mismatch_from_verified_reference_fails_and_closes(self):
        self.probe.sudo, self.probe.crypt, self.probe.tools = ["sudo"], "stock", {"dd": "dd"}
        self.probe.fd = 42
        self.enterContext(mock.patch.object(self.probe, "unchanged"))
        self.enterContext(mock.patch.object(sectors, "present", return_value=False))
        self.enterContext(mock.patch.object(self.probe, "mapping", return_value=(1, 2, "loop111")))
        command = self.enterContext(mock.patch.object(sectors, "command", side_effect=[b"", b"bad", b""]))
        with self.assertRaisesRegex(sectors.Check, "provider-to-kernel"):
            self.probe.reference(b"private", 1, {0: bytes(3 * 4096)}, write=False)
        self.assertEqual(command.call_count, 3)
        self.assertEqual(command.call_args.args[:3], ("sudo", "stock", "close"))


if __name__ == "__main__":
    unittest.main()
