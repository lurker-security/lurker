"""Check that the native partition observer admits only the assigned idle disk."""

from copy import deepcopy
from pathlib import Path
import runpy
import unittest
import xml.etree.ElementTree as ET


SCRIPT = Path(__file__).resolve().parents[1] / "test-freebsd-partition-identity.py"
NATIVE = runpy.run_path(str(SCRIPT))
UUID = "bf0d160b-2baa-4260-bc1c-683e95fdcd53"
SIZE = 5 * 1024**3
PART_SIZE = 4 * 1024**3
ASSIGNED = {"kind": "guest-disk", "serial": "TEST-F02", "bytes": SIZE, "transport": "virtio", "partition_uuid": UUID}
MOUNTS = "/dev/gpt/system / ufs rw 1 1\ndevfs /dev devfs rw 0 0\n"
SWAPS = "Device 1K-blocks Used Avail Capacity\n/dev/gpt/swap 1024 0 1024 0%\n"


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
