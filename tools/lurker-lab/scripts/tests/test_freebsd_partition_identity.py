"""Check that the native partition observer admits only the assigned idle disk."""

from copy import deepcopy
import json
from pathlib import Path
import runpy
import unittest
from unittest.mock import Mock, patch
import xml.etree.ElementTree as ET


SCRIPT = Path(__file__).resolve().parents[3] / "qa" / "cases/test-freebsd-partition-identity.py"
NATIVE = runpy.run_path(str(SCRIPT))
UUID = "bf0d160b-2baa-4260-bc1c-683e95fdcd53"
SIZE = 5 * 1024**3
PART_SIZE = 4 * 1024**3
ASSIGNED = {"kind": "guest-disk", "serial": "TEST-F02", "bytes": SIZE, "transport": "virtio", "partition_uuid": UUID}
MOUNTS = "/dev/gpt/system / ufs rw 1 1\ndevfs /dev devfs rw 0 0\n"
SWAPS = "Device 1K-blocks Used Avail Capacity\n/dev/gpt/swap 1024 0 1024 0%\n"
VIRTUAL = dict(kind="virtual-disk", transport="camsim", serial="LL123456789abcd", partition_uuid=UUID,
               bytes=PART_SIZE + 2 * 1024**2, backing=dict(path="/private/disk.img", device=1, inode=2,
                                                          lunid="a" * 24, port="0"))
CAM = "scbus2 on camsim0 bus 0:\n<FREEBSD CTLDISK 0001> at scbus2 target 0 lun 0 (da0,pass0)\n"


def geom():
    return ET.fromstring(f"""<mesh>
  <class id="disk-class"><name>DISK</name><geom id="disk-geom"><name>vtbd1</name>
    <provider id="disk"><name>vtbd1</name><mode>r0w0e0</mode><mediasize>{SIZE}</mediasize>
      <sectorsize>512</sectorsize><config><ident>TEST-F02</ident></config></provider>
  </geom></class>
  <class id="part-class"><name>PART</name><geom id="part-geom"><name>vtbd1</name>
    <config><scheme>GPT</scheme><state>OK</state><first>34</first><last>{SIZE // 512 - 34}</last></config>
    <consumer id="part-consumer"><provider ref="disk"/></consumer>
    <provider id="part"><name>vtbd1p1</name><mode>r0w0e0</mode><mediasize>{PART_SIZE}</mediasize><sectorsize>512</sectorsize>
      <config><type>freebsd-ufs</type><rawuuid>{UUID}</rawuuid><offset>1048576</offset><length>{PART_SIZE}</length>
        <start>2048</start><end>{2048 + PART_SIZE // 512 - 1}</end></config></provider>
  </geom></class>
  <class id="label-class"><name>LABEL</name><geom id="label-geom"><name>vtbd1p1</name>
    <consumer id="label-consumer"><provider ref="part"/></consumer>
    <provider id="label"><name>gpt/test-label</name><mode>r0w0e0</mode></provider>
  </geom></class>
</mesh>""")


class FreeBSDPartitionIdentityTests(unittest.TestCase):
    def test_command_recheck_refuses_a_changed_claim_or_machine_lock(self):
        verify = NATIVE["verify_backing"]
        transaction = "f" * 32
        backing = VIRTUAL["backing"] | {"path": f"/private/disk-{transaction}/disk.img"}
        assignment = VIRTUAL | {"backing": backing}
        owner = {"token": "abc", "operation": "test"}
        claim = {"request": {"transaction": transaction, "owner": owner}, "assignment": assignment}
        claim_bytes = json.dumps(claim).encode()
        lock = json.dumps(owner).encode()
        replacement = json.dumps(owner | {"operation": "other"}).encode()
        for records in ((claim_bytes, replacement, b"abc"), (claim_bytes, lock, b"changed"),
                        (json.dumps(claim | {"assignment": VIRTUAL}).encode(), lock, b"abc")):
            with patch.dict(verify.__globals__, native_output=Mock(side_effect=[b"0\n0\n", b"<ports/>"]),
                            local_port=Mock(return_value="0"), backing_identity=Mock(return_value=(1, 2, UUID)),
                            private_record=Mock(side_effect=records)), self.assertRaisesRegex(ValueError, "machine lock"):
                verify(assignment, online=True)

    def test_private_disk_must_be_the_exact_cam_disk_and_gpt_extent(self):
        tree = ET.fromstring(ET.tostring(geom()).replace(b"vtbd1", b"da0"))
        disk = tree.find("class[name='DISK']/geom/provider")
        disk.find("mediasize").text = str(VIRTUAL["bytes"])
        disk.find("config/ident").text = VIRTUAL["serial"]
        ET.SubElement(disk.find("config"), "lunid").text = "FREEBSD " + VIRTUAL["backing"]["lunid"]
        ET.SubElement(disk.find("config"), "descr").text = "FREEBSD CTLDISK"
        tree.find("class[name='PART']/geom/config/last").text = str(VIRTUAL["bytes"] // 512 - 34)

        def observe(assignment=VIRTUAL, cam=CAM):
            return NATIVE["partition_record"](assignment, "btrfs", ET.tostring(tree), cam, MOUNTS, SWAPS)

        record = observe()
        self.assertEqual((record["source"], record["medium"], record["pass_node"]), ("/dev/da0p1", "virtual-disk", "/dev/pass0"))
        for bad in ("camsim0", "target 0", "lun 0", "pass0"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                observe(cam=CAM.replace(bad, "other"))
        with self.assertRaises(ValueError):
            observe({k: v for k, v in VIRTUAL.items() if k != "backing"} | {"kind": "guest-disk"})
        disk.find("config/lunid").text += "x"
        with self.assertRaises(ValueError):
            observe()

    def test_only_the_isolated_local_port_and_original_file_lun_are_eligible(self):
        ports = ET.fromstring("""<ctlportlist>
          <targ_port id="0"><frontend_type>camsim</frontend_type><port_name>camsim</port_name>
            <port_type>8</port_type><online>NO</online></targ_port>
          <targ_port id="1"><frontend_type>ioctl</frontend_type></targ_port>
          <targ_port id="2"><frontend_type>tpc</frontend_type></targ_port></ctlportlist>""")
        self.assertEqual(NATIVE["local_port"](ports, online=False), "0")
        with self.assertRaises(ValueError):
            NATIVE["local_port"](ports, online=True)
        for change in ("iscsi", "lun_map"):
            copy = deepcopy(ports)
            if change == "iscsi":
                copy[2].find("frontend_type").text = change
            else:
                ET.SubElement(copy[0], change).text = "on"
            with self.assertRaises(ValueError):
                NATIVE["local_port"](copy, online=False)
        luns = ET.fromstring(f"""<ctllunlist><lun id="0">
          <backend_type>block</backend_type><lun_type>0</lun_type><size>{VIRTUAL['bytes'] // 512}</size>
          <blocksize>512</blocksize><serial_number>{VIRTUAL['serial']}</serial_number>
          <device_id>{VIRTUAL['backing']['lunid']}</device_id><file>/private/disk.img</file></lun></ctllunlist>""")
        NATIVE["check_lun"](luns, VIRTUAL)
        for field in luns[0]:
            copy = deepcopy(luns)
            copy[0].find(field.tag).text += "x"
            with self.subTest(field=field.tag), self.assertRaises(ValueError):
                NATIVE["check_lun"](copy, VIRTUAL)
        luns.append(deepcopy(luns[0]))
        with self.assertRaises(ValueError):
            NATIVE["check_lun"](luns, VIRTUAL)

    def claim(self, root, *, assignment=ASSIGNED, mounts=MOUNTS, swaps=SWAPS):
        return NATIVE["partition_record"](assignment, "btrfs", ET.tostring(root), "", mounts, swaps)

    def test_original_assignment_binds_transport_identity_and_extent(self):
        self.assertEqual(self.claim(geom()), {"medium": "guest-disk", "disk_id": "vtbd1", "serial": "TEST-F02",
                                             "transport": "virtio", "disk_bytes": SIZE, "parent": "/dev/vtbd1",
                                             "source": "/dev/vtbd1p1", "partition_uuid": UUID, "offset_bytes": 1048576,
                                             "length_bytes": PART_SIZE, "sector_bytes": 512, "holders": []})
        for field, changed in (("transport", "usb"), ("bytes", SIZE + 512), ("serial", "TEST-F03"),
                               ("partition_uuid", "a" + UUID[1:])):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.claim(geom(), assignment=ASSIGNED | {field: changed})

    def test_mounted_and_swapped_aliases_and_native_holders_are_refused(self):
        with self.assertRaises(ValueError):
            self.claim(geom(), mounts=MOUNTS.replace("gpt/system", "gpt/test-label"))
        with self.assertRaises(ValueError):
            self.claim(geom(), swaps=SWAPS.replace("gpt/swap", "gpt/test-label"))
        root = geom()
        sibling = ET.SubElement(root.find("class[name='PART']/geom"), "provider", id="busy-sibling")
        ET.SubElement(sibling, "name").text = "vtbd1p2"
        ET.SubElement(sibling, "mode").text = "r1w0e0"
        with self.assertRaises(ValueError):
            self.claim(root)

    def test_partition_must_bind_the_original_disk_and_exact_gpt_extent(self):
        for field, changed in (("class[name='PART']/geom/provider/config/offset", "1049088"),
                               ("class[name='PART']/geom/provider/config/type", "efi"),
                               ("class[name='PART']/geom/config/last", "1000")):
            root = geom()
            root.find(field).text = changed
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.claim(root)
        root = geom()
        disk = root.find("class[name='DISK']/geom")
        duplicate = ET.SubElement(root.find("class[name='DISK']"), "geom", id="duplicate-geom")
        provider = ET.SubElement(duplicate, "provider", id="duplicate-disk")
        provider.append(disk.find("provider/config"))
        with self.assertRaisesRegex(ValueError, "exactly one native disk"):
            self.claim(root)

    def test_usb_transport_comes_from_cam_bus(self):
        rows = "scbus0 on umass-sim0 bus 0:\n<Test> at scbus0 target 0 lun 0 (pass0,da0)\n"
        self.assertEqual(NATIVE["disk_transport"]("da0", rows), "usb")
        self.assertIsNone(NATIVE["disk_transport"]("da1", rows))

    def test_native_diskid_alias_is_distinct_from_a_duplicate_partition_uuid(self):
        root = geom()
        table = root.find("class[name='PART']/geom")
        alias = root.find("class[name='LABEL']/geom")
        alias.find("consumer/provider").set("ref", "disk")
        alias.find("provider/name").text = "diskid/DISK-TEST-F02"

        def add_partition(ref, suffix):
            copy = deepcopy(table)
            for node in copy.iter():
                if node.get("id"):
                    node.set("id", node.get("id") + suffix)
            copy.find("consumer/provider").set("ref", ref)
            root.find("class[name='PART']").append(copy)

        add_partition("label", "-alias")
        self.assertEqual(self.claim(root)["source"], "/dev/vtbd1p1")
        other = ET.SubElement(root.find("class[name='DISK']"), "geom", id="other-disk-geom")
        ET.SubElement(other, "provider", id="other-disk")
        add_partition("other-disk", "-duplicate")
        with self.assertRaisesRegex(ValueError, "exactly one native partition"):
            self.claim(root)
