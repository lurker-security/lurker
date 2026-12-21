from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from lurker_lab.suites.openbsd import openbsd_crypto_chain as chain
from lurker_lab.suites.openbsd.openbsd_raid1c_observer import administrator_raid1c_observer_source
from lurker_lab.suites.openbsd.openbsd_storage_fixture import administrator_openbsd_fixture_source


BIOCTL = """Volume      Status               Size Device
softraid0 0 Online          536723456 sd2     CRYPTO
          0 Online          536870912 0:0.0   noencl <vnd3a>
"""
MOUNT = "/dev/sd0a on / type ffs (local)\n/dev/sd2a on /fixture/mnt type ffs (local, synchronous)\n"
FSID = "0204100000000000"
MOUNT_PROOF = {"source": "/dev/sd2a", "mountpoint": "/fixture/mnt", "filesystem": "ffs", "readonly": False,
               "root": {"device": 1042, "inode": 2, "mode": 0o40700, "uid": 1000, "gid": 1000}}


class ChainObservationTests(unittest.TestCase):
    def test_both_administrator_programs_read_the_original_mount_flags(self):
        for program in (administrator_raid1c_observer_source, administrator_openbsd_fixture_source):
            with self.subTest(program=program.__name__):
                frozen = {}
                exec(program(filesystem='ufs1').rsplit('\ntry:\n', 1)[0], frozen)
                frozen['root_path'] = Path
                self.assertEqual(frozen['writable_mount_flags'](MOUNT_PROOF, lambda _: MOUNT), ['local', 'synchronous'])

    def test_bioctl_binds_one_online_file_backed_crypto_member(self):
        self.assertEqual(chain.crypto_volume(BIOCTL, "sd2"), {
            "disk": "sd2", "member": "vnd3", "volume_bytes": 536723456, "member_bytes": 536870912,
        })

    def test_bioctl_refuses_incomplete_or_different_device_chain(self):
        duplicates = BIOCTL + BIOCTL.splitlines()[-1] + "\n"
        for wrong in (duplicates, BIOCTL.replace("sd2", "sd1"), BIOCTL.replace("vnd3a", "sd3a"),
                      BIOCTL.replace("vnd3a", "vnd3c"), BIOCTL.replace("CRYPTO", "RAID1C"),
                      BIOCTL.replace("Online", "Offline"), BIOCTL.replace("536870912", "key disk")):
            with self.subTest(listing=wrong), self.assertRaises(ValueError):
                chain.crypto_volume(wrong, "sd2")

    def test_fuse_crypto_disk_uses_the_original_vnode_identity(self):
        unwanted = BIOCTL.splitlines(keepends=True)[1:]
        packet = BIOCTL + ''.join(unwanted).replace('sd2', 'sd9').replace('vnd3', 'vnd4')
        source = {'device': 21, 'inode': 77}

        def vnode(unit):
            return {'source_device': 21, 'source_inode': 77 if unit == 'vnd3' else 90}

        self.assertEqual(chain.openbsd_crypto_exchange_disk(packet, source, vnode), 'sd2')
        for inode in (16, 20):
            with self.subTest(inode=inode), self.assertRaises(ValueError):
                chain.openbsd_crypto_exchange_disk(packet, source | {'inode': inode}, vnode)
        with self.assertRaises(ValueError):
            chain.openbsd_crypto_exchange_disk(packet.replace('vnd4', 'vnd3'), source, vnode)

    def test_mount_requires_agreement_between_root_observer_and_native_table(self):
        expected = MOUNT_PROOF | {"mount_id": "fsid:" + FSID}
        native = MOUNT_PROOF | {"fsid": FSID}
        lock = {"uid": 1000}
        with mock.patch.object(chain, "observe_openbsd_mount", return_value=native) as observe, \
             mock.patch.object(chain, "root_path", side_effect=Path):
            query = mock.Mock(return_value=MOUNT)
            self.assertEqual(chain.native_mount_record(expected, lock, query), native | {"flags": ["local", "synchronous"]})
            observe.assert_called_once_with({"schema": 1, "lock": lock, "path": "/fixture/mnt"})
            query.assert_called_once_with(["/sbin/mount"])
            for table in (MOUNT.replace("synchronous", "read-only"), MOUNT.replace("sd2a", "sd3a"),
                          MOUNT + "/dev/sd2a on /another type ffs (local)\n"):
                with self.subTest(table=table), self.assertRaisesRegex(ValueError, "kernel mount table"):
                    chain.native_mount_record(expected, lock, lambda _command: table)
            with self.assertRaisesRegex(ValueError, "administrator FSID"):
                chain.native_mount_record(expected | {"mount_id": "fsid:0000000000000001"}, lock, query)

    def test_full_chain_rereads_original_vnode_and_refuses_replacement(self):
        with tempfile.TemporaryDirectory() as fixture:
            image = Path(fixture) / "image"
            with image.open("xb") as stream:
                stream.truncate(536870912)
            image.chmod(0o600)
            source = chain.storage_source_record(image.lstat())
            claim = {"image": str(image), "mountpoint": "/fixture/mnt", "source": source,
                     "lock": {"uid": source["uid"], "boot": "1"}}
            expected = MOUNT_PROOF | {"system": "OpenBSD", "fsid_authority": "administrator",
                                      "root": MOUNT_PROOF["root"] | {"uid": source["uid"]}}
            node = SimpleNamespace(st_dev=12, st_ino=19, st_mode=stat.S_IFBLK | 0o640, st_uid=0, st_rdev=1042)
            original_lstat = Path.lstat

            def lstat(path):
                return node if path == Path("/dev/sd2a") else original_lstat(path)

            vnode = {"source_device": source["device"], "source_inode": source["inode"]}
            query = mock.Mock(return_value={'exit': 0, 'stdout': BIOCTL, 'stderr': ''})
            with mock.patch.object(Path, "lstat", lstat), \
                 mock.patch.object(chain, "root_path", side_effect=lambda value, *_args: Path(value)), \
                 mock.patch.object(chain, "native_mount_record", return_value={"mount_id": FSID, "flags": ["synchronous"]}) as mount, \
                 mock.patch.object(chain, "guard_owner"), \
                 mock.patch.object(chain, "raw_ffs2_identity", return_value={"filesystem_bytes": 536723456}), \
                 mock.patch.object(chain, "vnode_backing_identity", return_value=vnode) as backing:
                result = chain.observe_openbsd_crypto_chain(claim, expected, query)
                self.assertEqual(result["vnode"], vnode)
                self.assertEqual(result["mount"], expected)
                self.assertEqual(result["mount_flags"], ["synchronous"])
                self.assertEqual(backing.call_args_list, [mock.call("vnd3")] * 2)
                self.assertEqual(mount.call_count, 2)
                backing.side_effect = [vnode, vnode | {"source_inode": source["inode"] + 1}]
                with self.assertRaisesRegex(ValueError, "different backing file"):
                    chain.observe_openbsd_crypto_chain(claim, expected, query)


if __name__ == "__main__":
    unittest.main()
