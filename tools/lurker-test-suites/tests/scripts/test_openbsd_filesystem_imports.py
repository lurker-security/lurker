"""Test the OpenBSD reader assertions with private files and simulated CLI results."""

import errno
import hashlib
import importlib.util
import io
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock


SCRIPTS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(SCRIPTS / "src/lurker_lab/suites/native"))
SPEC = importlib.util.spec_from_file_location("openbsd_filesystem_imports", SCRIPTS / "src/lurker_lab/suites/native/openbsd_filesystem_imports.py")
IMPORTS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(IMPORTS)


class OpenBSDImportAssertions(unittest.TestCase):
    def test_missing_native_reader_blocks_before_any_fixture_allocation(self):
        args = ["imports", "--binary", "/binary", "--backend", "/backend", "--root", "/test",
                "--commit", "a" * 40, "--filesystem", "ext4", "--raw-image", "/seed.img",
                "--seed-sha256", "a" * 64]
        with mock.patch.object(sys, "argv", args), mock.patch.object(sys, "stdout", new_callable=io.StringIO) as out, \
             mock.patch.object(IMPORTS.platform, "system", return_value="OpenBSD"), \
             mock.patch.object(IMPORTS.os, "geteuid", return_value=0), \
             mock.patch.object(IMPORTS.Path, "is_file", return_value=False), \
             mock.patch.object(IMPORTS.tempfile, "mkdtemp") as allocate:
            self.assertEqual(IMPORTS.main(), 2)
            self.assertIn('"missing_native_reader": "/sbin/mount_ext2fs"', out.getvalue())
            allocate.assert_not_called()

    def test_long_mount_path_stops_before_the_seed_copy(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root) / ("r" * 72)
            directory.mkdir()
            args = ["imports", "--binary", "/binary", "--backend", "/backend", "--root", str(directory),
                    "--commit", "a" * 40, "--filesystem", "ext4", "--raw-image", "/seed.img",
                    "--seed-sha256", "a" * 64]
            with mock.patch.object(sys, "argv", args), mock.patch.object(sys, "stderr", new_callable=io.StringIO) as out, \
                 mock.patch.object(IMPORTS.platform, "system", return_value="OpenBSD"), \
                 mock.patch.object(IMPORTS.os, "geteuid", return_value=0), \
                 mock.patch.object(IMPORTS.Path, "is_file", return_value=True), \
                 mock.patch.object(IMPORTS.os, "access", return_value=True), self.assertRaises(SystemExit):
                IMPORTS.main()
            self.assertIn("less than 90 bytes", out.getvalue())
            self.assertEqual(list(directory.iterdir()), [])

    def test_seed_rejects_changed_or_symlinked_input(self):
        with tempfile.TemporaryDirectory() as root:
            seed = Path(root) / "seed.img"
            content = b"frozen native filesystem seed"
            seed.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            self.assertEqual(IMPORTS.verify_seed(seed, digest), {"bytes": len(content), "sha256": digest})
            link = Path(root) / "seed-link.img"
            link.symlink_to(seed)
            with self.assertRaisesRegex(ValueError, "regular file"):
                IMPORTS.verify_seed(link, digest)
            seed.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "frozen SHA-256"):
                IMPORTS.verify_seed(seed, digest)

    def test_reader_requires_a_refused_write(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            with mock.patch.object(IMPORTS.os, "open", side_effect=OSError(errno.EROFS, "read-only")):
                self.assertEqual(IMPORTS.refused_write(directory), "EROFS")
            with mock.patch.object(IMPORTS.os, "open", side_effect=OSError(errno.ENOSPC, "full")):
                with self.assertRaises(OSError) as error:
                    IMPORTS.refused_write(directory)
                self.assertEqual(error.exception.errno, errno.ENOSPC)
            with self.assertRaisesRegex(RuntimeError, "accepted a new file"):
                IMPORTS.refused_write(directory)

    def test_reader_checks_the_mapping_type_and_flags_before_the_write_probe(self):
        target = Path("/fixture/mount")
        line = "/dev/vnd1a on /fixture/mount type ext2fs (local, read-only)"
        self.assertTrue(IMPORTS.readonly_ext4(line, target))
        for changed in (line.replace("read-only", "synchronous"), line.replace("ext2fs", "ffs"),
                        line.replace("vnd1a", "other"), line + "\n" + line, ""):
            with self.subTest(inventory=changed):
                self.assertFalse(IMPORTS.readonly_ext4(changed, target))

    def test_reader_extent_requires_one_matching_terminal_partition(self):
        label = "bytes/sector: 512\ntotal sectors: 1024\n  a: 960 64 MSDOS\n  c: 1024 0 unused\n"
        self.assertEqual(IMPORTS.reader_extent(label, 524288, 491520),
                         {"offset": 32768, "bytes": 491520, "image_bytes": 524288})
        invalid = [label.replace("960", "959"), label + "  a: 960 64 unused\n",
                   label.replace("MSDOS", "unused"), label.replace("512", "4096"),
                   label + "total sectors: 1024\n"]
        for changed in invalid:
            with self.subTest(label=changed), self.assertRaises(ValueError):
                IMPORTS.reader_extent(changed, 524288, 491520)
        with self.assertRaisesRegex(ValueError, "does not fit"):
            IMPORTS.reader_extent(label, 524288, 491521)

    def test_reader_mapping_requires_the_exact_image_and_one_private_vnode(self):
        image = Path("/fixture/vault.img")
        auxiliary = "/tmp/.veracrypt_aux_mnt-" + "a" * 32
        listing = f"Volume: {image}\nVirtual Device: /dev/vnd2c\nLurker Auxiliary Directory: {auxiliary}\n"
        self.assertEqual(IMPORTS.reader_mapping(listing, image), ("vnd2", Path(auxiliary) / "volume"))
        for changed in (listing + listing, listing.replace(str(image), "/other"), listing.replace("vnd2c", "vnd2a"),
                        listing.replace("vnd2c", "other"), listing.replace(auxiliary, "/tmp/other")):
            with self.subTest(listing=changed), self.assertRaises(ValueError):
                IMPORTS.reader_mapping(changed, image)

    @mock.patch.object(IMPORTS.os.path, "ismount", return_value=True)
    def test_native_mapping_requires_private_regular_file_and_same_inode(self, ismount):
        path = mock.Mock(spec=Path)
        path.__str__ = mock.Mock(return_value="/tmp/.veracrypt_aux_mnt-" + "a" * 32 + "/volume")
        path.parent.lstat.return_value = SimpleNamespace(st_uid=0, st_mode=stat.S_IFDIR | 0o700, st_dev=14)
        info = SimpleNamespace(st_uid=0, st_mode=stat.S_IFREG | 0o600, st_dev=14, st_ino=73, st_size=524288)
        path.lstat.return_value = info
        observation = f"vnd2: covering {path} on fusefs, inode 73"
        self.assertEqual(IMPORTS.owned_auxiliary(observation, "vnd2", path),
                         {"device": 14, "inode": 73, "bytes": 524288})
        invalid = [observation.replace("inode 73", "inode 74"), observation.replace("vnd2", "vnd7"),
                   observation.replace("/volume", "/other")]
        for changed in invalid:
            with self.subTest(observation=changed), self.assertRaises(ValueError):
                IMPORTS.owned_auxiliary(changed, "vnd2", path)
        info.st_mode = stat.S_IFREG | 0o644
        with self.assertRaises(ValueError):
            IMPORTS.owned_auxiliary(observation, "vnd2", path)
        info.st_mode = stat.S_IFREG | 0o600
        ismount.return_value = False
        with self.assertRaisesRegex(ValueError, "private mount"):
            IMPORTS.owned_auxiliary(observation, "vnd2", path)

    def test_native_reader_closes_its_mount_after_partial_startup_failure(self):
        target = Path("/private-native-fixture/mount")
        command = ["/sbin/mount", "-t", "ext2fs", "-o", "ro", "fixture", target]
        runner = mock.Mock(side_effect=[RuntimeError("Reader startup failed"), None])
        with mock.patch.object(IMPORTS.os.path, "ismount", side_effect=[False, True, False]):
            with self.assertRaisesRegex(RuntimeError, "startup failed"):
                with IMPORTS.native_reader(runner, command, target):
                    self.fail("Reader workload ran after partial startup")
        self.assertEqual(runner.call_args_list, [mock.call(command), mock.call(["/sbin/umount", target])])

    def test_native_reader_does_not_touch_existing_mount(self):
        runner = mock.Mock()
        with mock.patch.object(IMPORTS.os.path, "ismount", return_value=True):
            with self.assertRaisesRegex(RuntimeError, "newly created mountpoint"):
                with IMPORTS.native_reader(runner, ["/sbin/mount_ext2fs"], Path("/existing")):
                    self.fail("Reader used an existing mount")
        runner.assert_not_called()

    def test_create_refusal_requires_the_stable_policy_without_a_prompt_or_a_target(self):
        binary = Path("/usr/local/bin/lurker")
        expected = "lurker: ext4 is unavailable in stable builds on openbsd."
        refused = {"exit_code": 1, "prompts": 0, "timed_out": False}
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            log = directory / "cli-create-rejected.log"
            target = directory / "rejected-create.img"
            log.write_text(expected + "\r\n")
            with mock.patch.object(IMPORTS.payload, "terminal", return_value=refused) as terminal:
                self.assertEqual(IMPORTS.refused_create(binary, directory),
                                 {"exit": 1, "prompts": 0, "diagnostic": expected, "target_absent": True})
                terminal.assert_called_once_with(
                    [str(binary), "create", "--method", "veracrypt", "--filesystem", "ext4",
                     "--color=never", str(target), "--size=512MiB"], None, 180, log)
            for status, line in ((refused, "imports are read-only."), (refused, "command not found"),
                                 (refused | {"exit_code": 0}, expected), (refused | {"exit_code": -11}, expected),
                                 (refused | {"prompts": 1}, expected), (refused | {"timed_out": True}, expected)):
                with self.subTest(status=status, line=line), mock.patch.object(IMPORTS.payload, "terminal", return_value=status):
                    log.write_text(line)
                    with self.assertRaisesRegex(RuntimeError, "reject ext4 creation"):
                        IMPORTS.refused_create(binary, directory)

            def publish_target(*_):
                target.symlink_to("missing")
                return refused

            log.write_text(expected)
            with mock.patch.object(IMPORTS.payload, "terminal", side_effect=publish_target):
                with self.assertRaisesRegex(RuntimeError, "reject ext4 creation"):
                    IMPORTS.refused_create(binary, directory)
            with mock.patch.object(IMPORTS.payload, "terminal") as terminal:
                with self.assertRaisesRegex(RuntimeError, "fresh target path"):
                    IMPORTS.refused_create(binary, directory)
                terminal.assert_not_called()


if __name__ == "__main__":
    unittest.main()
